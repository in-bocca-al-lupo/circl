//go:build ignore
// +build ignore

// Autogenerates the FrodoKEM parameter set packages from templates to
// prevent too much duplicated code between them.
package main

import (
	"bytes"
	"fmt"
	"go/format"
	"os"
	"strings"
	"text/template"
)

// Instance is a FrodoKEM parameter set, as listed in Section 9 of
// draft-longa-cfrg-frodokem-03.
type Instance struct {
	Name      string // as in the spec
	N         int
	LogQ      int
	B         int
	CDF       string
	Ephemeral bool

	// Package and scheme name, if they differ from those derived from Name.
	Package string
	Scheme  string
}

func (m Instance) Pkg() string {
	if m.Package != "" {
		return m.Package
	}
	return strings.NewReplacer("kem", "", "-", "").Replace(strings.ToLower(m.Name))
}

func (m Instance) SchemeName() string {
	if m.Scheme != "" {
		return m.Scheme
	}
	return m.Name
}

// SecSize is lensec/8; it equals B*nHat^2/8 for every parameter set.
func (m Instance) SecSize() int { return m.B * 8 }

func (m Instance) SeedSESize() int {
	if m.Ephemeral {
		return m.SecSize()
	}
	return 2 * m.SecSize()
}

func (m Instance) SaltSize() int {
	if m.Ephemeral {
		return 0
	}
	return 2 * m.SecSize()
}

// Shake is the SHAKE variant used for hashing (Table 1).
func (m Instance) Shake() string {
	if m.SecSize() == 16 {
		return "NewShake128"
	}
	return "NewShake256"
}

// Standard is the name of the corresponding standard (salted) variant.
func (m Instance) Standard() string { return strings.TrimPrefix(m.Name, "e") }

var (
	// T_X from Table 5.
	cdf640  = "4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767"
	cdf976  = "5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767"
	cdf1344 = "9142, 23462, 30338, 32361, 32725, 32765, 32767"

	Instances = []Instance{
		// The name FrodoKEM-640-SHAKE is taken by the frodo640shake package,
		// which implements the round 3 version (eFrodoKEM-640-SHAKE), so the
		// standard variant of FrodoKEM-640-SHAKE gets a distinct name.
		{
			Name: "FrodoKEM-640-SHAKE", N: 640, LogQ: 15, B: 2, CDF: cdf640,
			Package: "frodo640shakesalted", Scheme: "FrodoKEM-640-SHAKE-Salted",
		},
		{Name: "FrodoKEM-976-SHAKE", N: 976, LogQ: 16, B: 3, CDF: cdf976},
		{Name: "FrodoKEM-1344-SHAKE", N: 1344, LogQ: 16, B: 4, CDF: cdf1344},
		{Name: "eFrodoKEM-976-SHAKE", N: 976, LogQ: 16, B: 3, CDF: cdf976, Ephemeral: true},
		{Name: "eFrodoKEM-1344-SHAKE", N: 1344, LogQ: 16, B: 4, CDF: cdf1344, Ephemeral: true},
	}
	TemplateWarning = "// Code generated from"
)

func main() {
	tl, err := template.ParseFiles("templates/pkg.templ.go")
	if err != nil {
		panic(err)
	}
	for _, m := range Instances {
		buf := new(bytes.Buffer)
		if err := tl.Execute(buf, m); err != nil {
			panic(err)
		}
		code, err := format.Source(buf.Bytes())
		if err != nil {
			panic(fmt.Sprintf("error formatting code: %v", err))
		}
		res := string(code)
		offset := strings.Index(res, TemplateWarning)
		if offset == -1 {
			panic("Missing template warning in pkg.templ.go")
		}
		if err := os.MkdirAll(m.Pkg(), 0o755); err != nil {
			panic(err)
		}
		err = os.WriteFile(m.Pkg()+"/frodo.go", []byte(res[offset:]), 0o644)
		if err != nil {
			panic(err)
		}
	}
}
