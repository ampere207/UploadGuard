package pdf

import (
	"context"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

// pdfResources resolves XObjects through pdfcpu's object table.
type pdfResources struct {
	ctx  *model.Context
	dict types.Dict
}

func (r *pdfResources) xobject(name string) (string, []byte, matrix, resources, int, bool) {
	if r.dict == nil {
		return "", nil, identity, nil, 0, false
	}
	xo, err := r.ctx.DereferenceDict(r.dict["XObject"])
	if err != nil || xo == nil {
		return "", nil, identity, nil, 0, false
	}
	ref, ok := xo[name].(types.IndirectRef)
	if !ok {
		return "", nil, identity, nil, 0, false
	}
	sd, _, err := r.ctx.DereferenceStreamDict(ref)
	if err != nil || sd == nil {
		return "", nil, identity, nil, 0, false
	}
	kind := nameOf(sd.Dict["Subtype"])
	m := identity
	if arr, err := r.ctx.DereferenceArray(sd.Dict["Matrix"]); err == nil && len(arr) == 6 {
		for i, v := range arr {
			switch n := v.(type) {
			case types.Integer:
				m[i] = float64(n)
			case types.Float:
				m[i] = float64(n)
			}
		}
	}
	res := resources(r)
	if d, err := r.ctx.DereferenceDict(sd.Dict["Resources"]); err == nil && d != nil {
		res = &pdfResources{ctx: r.ctx, dict: d}
	}
	return kind, sd.Content, m, res, ref.ObjectNumber.Value(), true
}

// removeHidden analyzes every page and removes hidden text runs from page and form
// content streams. Pages whose content cannot be analyzed get empty content
// (their text is withheld rather than trusted). OCR-layer pages are left intact.
func removeHidden(ctx *model.Context, rep *Report, boxes []Box) error {
	for i := 1; i <= ctx.PageCount; i++ {
		info := &rep.PageInfo[i-1]
		d, _, inh, err := ctx.PageDict(context.Background(), i, true)
		if err != nil {
			return err
		}
		var res resources
		if inh != nil && inh.Resources != nil {
			res = &pdfResources{ctx: ctx, dict: inh.Resources}
		}
		content, err := ctx.PageContent(d, i)
		if err != nil {
			if err == model.ErrNoContent {
				continue
			}
			return err
		}
		pa := &pageAnalysis{box: boxes[i-1], edits: map[int]*streamEdits{}, formSeen: map[int]bool{}}
		if err := pa.interpret(content, 0, identity, res, 0); err != nil {
			info.Withheld = true
			if err := setContents(ctx, d, nil); err != nil {
				return err
			}
			continue
		}
		if pa.ocrLayer() {
			info.OCRLayer = true
			continue
		}
		counts := map[string]int{}
		for key, ed := range pa.edits {
			if len(ed.runs) == 0 {
				continue
			}
			for _, r := range ed.runs {
				counts[r.reason]++
			}
			if key == 0 {
				if err := setContents(ctx, d, ed.apply(content)); err != nil {
					return err
				}
				continue
			}
			e := ctx.Table[key]
			sd, ok := e.Object.(types.StreamDict)
			if !ok {
				return errUnanalyzable
			}
			sd.Content = ed.apply(sd.Content)
			if err := sd.Encode(); err != nil {
				return err
			}
			e.Object = sd
		}
		if len(counts) > 0 {
			info.Hidden = counts
		}
	}
	return nil
}

func setContents(ctx *model.Context, page types.Dict, content []byte) error {
	sd, err := ctx.NewStreamDictForBuf(content)
	if err != nil {
		return err
	}
	if err := sd.Encode(); err != nil {
		return err
	}
	ref, err := ctx.IndRefForNewObject(*sd)
	if err != nil {
		return err
	}
	page["Contents"] = *ref
	return nil
}
