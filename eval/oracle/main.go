// Command oracle is the browser execution oracle (spec §14.3). It loads every served
// output from ug-serve in headless Chromium, both as a top-level document and
// embedded via <img> and <object> on a different origin, and records script
// executions, JavaScript dialogs and any request beyond the file itself. A control
// run loads the unsanitized originals of must_not_execute corpus entries from an
// unsafe server: it must observe executions, which proves the oracle works.
//
//	go run ./eval/oracle -key $KEY [-browser /snap/bin/chromium]
//
// Origins are separate hosts mapped to 127.0.0.1 with --host-resolver-rules:
// ugcontent.test (ug-serve), app.test (embedding page), unsafe.test (control).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/chromedp/cdproto/browser"
	"github.com/chromedp/cdproto/debugger"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/chromedp"

	"github.com/ampere207/uploadguard/eval/corpus/manifest"
	"github.com/ampere207/uploadguard/eval/report"
)

const (
	binding    = "ugOracleExec"
	initSource = "ug-oracle-init.js"
	settle     = 800 * time.Millisecond
)

// initJS reports any call to the dialog functions our payloads use; any other page
// script is caught by Debugger.scriptParsed.
var initJS = `(() => {
  const hit = (k) => { try { window.` + binding + `(k); } catch (e) {} };
  for (const f of ['alert', 'confirm', 'prompt', 'print']) {
    const o = window[f];
    try { window[f] = function () { hit(f); return o && o.apply(this, arguments); }; } catch (e) {}
  }
})();
//# sourceURL=` + initSource

type observation struct {
	mu         sync.Mutex
	executions int
	dialogs    int
	requests   []string
}

// load opens target in a fresh tab and returns what happened. allowed are request
// URL prefixes that are expected (the test page and the file itself).
func load(parent context.Context, target string, allowed []string) (*observation, error) {
	ctx, cancel := chromedp.NewContext(parent)
	defer cancel()
	ctx, cancelT := context.WithTimeout(ctx, 15*time.Second)
	defer cancelT()
	obs := &observation{}
	if err := chromedp.Listen(ctx, func(ev any) {
		obs.mu.Lock()
		defer obs.mu.Unlock()
		switch e := ev.(type) {
		case *runtime.EventBindingCalled:
			if e.Name == binding {
				obs.executions++
			}
		case *debugger.EventScriptParsed:
			if e.URL != initSource && !strings.HasSuffix(e.URL, "/"+initSource) {
				obs.executions++
			}
		case *page.EventJavascriptDialogOpening:
			obs.dialogs++
			go func() {
				_, _ = chromedp.Call(ctx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: false})
			}()
		case *network.EventRequestWillBeSent:
			u := e.Request.URL
			for _, a := range allowed {
				if strings.HasPrefix(u, a) {
					return
				}
			}
			if strings.HasPrefix(u, "data:") || strings.HasPrefix(u, "about:") {
				return
			}
			obs.requests = append(obs.requests, u)
		}
	}); err != nil {
		return nil, err
	}
	steps := func(c context.Context) error {
		if _, err := chromedp.Call(c, runtime.AddBinding, runtime.AddBindingParams{Name: binding}); err != nil {
			return err
		}
		if _, err := chromedp.Call(c, page.AddScriptToEvaluateOnNewDocument, page.AddScriptToEvaluateOnNewDocumentParams{Source: initJS}); err != nil {
			return err
		}
		if _, err := chromedp.Call(c, debugger.Enable, debugger.EnableParams{}); err != nil {
			return err
		}
		return nil
	}
	if err := steps(ctx); err != nil {
		return nil, err
	}
	// Navigation of an attachment is aborted (downloads are denied): not an error.
	if err := chromedp.Do(ctx, chromedp.Navigate(target)); err != nil && !strings.Contains(err.Error(), "ERR_ABORTED") {
		obs.mu.Lock()
		defer obs.mu.Unlock()
		return obs, fmt.Errorf("navigate: %w", err)
	}
	_ = chromedp.Do(ctx, chromedp.Sleep(settle))
	obs.mu.Lock()
	defer obs.mu.Unlock()
	return obs, nil
}

// embedServer serves /embed?u=<url>&t=<type> pages on the app.test origin.
func embedServer() (string, func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("/embed", func(w http.ResponseWriter, r *http.Request) {
		u, t, m := r.URL.Query().Get("u"), r.URL.Query().Get("t"), r.URL.Query().Get("m")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		tag := fmt.Sprintf(`<img src="%s">`, html.EscapeString(u))
		if m == "object" {
			tag = fmt.Sprintf(`<object data="%s" type="%s" width="200" height="200"></object>`, html.EscapeString(u), html.EscapeString(t))
		}
		fmt.Fprintf(w, "<!doctype html><title>embed</title>%s", tag)
	})
	return serve(mux)
}

// unsafeServer serves the corpus originals inline with an extension-derived type and
// no protective headers: the control for the oracle.
func unsafeServer(root string) (string, func()) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(root, filepath.Clean("/"+r.URL.Path))
		b, err := os.ReadFile(p)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", mime.TypeByExtension(filepath.Ext(p)))
		_, _ = w.Write(b)
	})
	return serve(mux)
}

func serve(h http.Handler) (string, func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	return fmt.Sprint(ln.Addr().(*net.TCPAddr).Port), func() { _ = srv.Close() }
}

type api struct{ base, key string }

func (a api) contentURL(id string) (string, error) {
	req, _ := http.NewRequest(http.MethodGet, a.base+"/v1/files/"+id+"/content-url", nil)
	req.Header.Set("Authorization", "Bearer "+a.key)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var m struct {
		URL string `json:"url"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != 200 || json.Unmarshal(b, &m) != nil {
		return "", fmt.Errorf("content-url: HTTP %d", resp.StatusCode)
	}
	return m.URL, nil
}

func findBrowser(flagPath string) string {
	if flagPath != "" {
		return flagPath
	}
	for _, c := range []string{"chromium", "chromium-browser", "google-chrome", "/snap/bin/chromium"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

func main() {
	apiBase := flag.String("api", "http://127.0.0.1:8080", "ug-api base URL")
	key := flag.String("key", os.Getenv("UG_EVAL_KEY"), "API key with files:read")
	serveAddr := flag.String("serve", "127.0.0.1:8081", "ug-serve address (ugcontent.test maps here)")
	dir := flag.String("report", "eval/report", "report directory (reads results.json)")
	mpath := flag.String("manifest", "eval/corpus/manifest.yaml", "corpus manifest (control originals)")
	browserPath := flag.String("browser", "", "Chromium executable")
	flag.Parse()

	bin := findBrowser(*browserPath)
	if bin == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "oracle: needs Chromium (e.g. sudo snap install chromium) and -key")
		os.Exit(1)
	}
	var run report.Run
	if !report.Load(filepath.Join(*dir, "results.json"), &run) {
		fmt.Fprintln(os.Stderr, "oracle: run `make eval` first (no results.json)")
		os.Exit(1)
	}
	entries, err := manifest.Load(*mpath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
	embedPort, stopEmbed := embedServer()
	defer stopEmbed()
	unsafePort, stopUnsafe := unsafeServer(filepath.Dir(*mpath))
	defer stopUnsafe()
	_, servePort, _ := net.SplitHostPort(*serveAddr)

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(bin),
		chromedp.Flag("host-resolver-rules", "MAP ugcontent.test 127.0.0.1, MAP app.test 127.0.0.1, MAP unsafe.test 127.0.0.1"),
	)
	actx, cancelA := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancelA()
	bctx, cancelB := chromedp.NewContext(actx)
	defer cancelB()
	if _, err := chromedp.CallBrowser(bctx, browser.SetDownloadBehavior, browser.SetDownloadBehaviorParams{Behavior: browser.SetDownloadBehaviorBehaviorDeny}); err != nil {
		fmt.Fprintln(os.Stderr, "oracle: browser start:", err)
		os.Exit(1)
	}
	version := strings.TrimSpace(func() string { b, _ := exec.Command(bin, "--version").Output(); return string(b) }())
	out := report.Oracle{Browser: version}
	a := api{base: *apiBase, key: *key}
	embedBase := "http://app.test:" + embedPort + "/embed"

	check := func(path, target, ctype string, control bool) {
		modes := []string{"top_level"}
		if strings.HasPrefix(ctype, "image/") {
			modes = append(modes, "img", "object")
		}
		for _, m := range modes {
			u := target
			allowed := []string{target}
			if m != "top_level" {
				u = embedBase + "?m=" + m + "&t=" + url.QueryEscape(ctype) + "&u=" + url.QueryEscape(target)
				allowed = append(allowed, embedBase)
			}
			r := report.OracleResult{Path: path, Mode: m, Control: control, Requests: []string{}}
			obs, err := load(bctx, u, allowed)
			if err != nil {
				r.Error = err.Error()
			}
			if obs != nil {
				r.Executions, r.Dialogs, r.Requests = obs.executions, obs.dialogs, append(r.Requests, obs.requests...)
			}
			out.Results = append(out.Results, r)
			fmt.Printf("%-8s %-9s exec=%d dialogs=%d req=%d %s\n", map[bool]string{true: "control", false: "served"}[control], m, r.Executions, r.Dialogs, len(r.Requests), path)
		}
	}

	for _, f := range run.Files {
		if f.FileID == "" || (f.Verdict != "CLEAN" && f.Verdict != "SANITIZED") || f.ContentURL == "" {
			continue
		}
		cu, err := a.contentURL(f.FileID) // fresh URL (private ones are short-lived)
		if err != nil {
			continue
		}
		pu, err := url.Parse(cu)
		if err != nil {
			continue
		}
		pu.Host = "ugcontent.test:" + servePort
		check(f.Path, pu.String(), f.OutputType, false)
	}
	for _, e := range entries {
		if e.Expect.MustNotExecute {
			check(e.Path, "http://unsafe.test:"+unsafePort+"/"+e.Path, mime.TypeByExtension(filepath.Ext(e.Path)), true)
		}
	}
	if err := report.Save(filepath.Join(*dir, "oracle.json"), out); err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
	if err := report.WriteMarkdown(*dir); err != nil {
		fmt.Fprintln(os.Stderr, "oracle:", err)
		os.Exit(1)
	}
	served, control := 0, 0
	for _, r := range out.Results {
		n := r.Executions + r.Dialogs + len(r.Requests)
		if r.Control {
			control += n
		} else {
			served += n
		}
	}
	fmt.Printf("sanitized outputs: %d events (must be 0); control originals: %d events (must be > 0)\n", served, control)
	if served != 0 || control == 0 {
		os.Exit(2)
	}
}
