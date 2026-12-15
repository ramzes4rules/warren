package config

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ramzes4rules/warren/ssh/algo"
)

// Algorithms applies the host's KexAlgorithms, Ciphers, MACs and
// HostKeyAlgorithms to base, with OpenSSH semantics:
//
//	list      exactly these, in this order
//	+list     append to the defaults
//	-list     remove from the defaults (wildcards allowed)
//	^list     put first
//
// Names this library does not implement (e.g. sntrup761x25519-sha512) are
// ignored. If base is the modern profile and the lists need legacy
// algorithms (e.g. "+ssh-rsa"), the result is based on the compat profile,
// as OpenSSH would allow them too; connections using them are reported in
// audit events. A FIPS base never widens: such lists are an error.
func (h *Host) Algorithms(base algo.Profile) (algo.Profile, error) {
	if h.KexAlgorithms == "" && h.Ciphers == "" && h.MACs == "" && h.HostKeyAlgorithms == "" {
		return base, nil
	}
	universe := base
	if base.Name() == algo.NameModern {
		universe = algo.Compat()
	}
	type kind struct {
		spec          string
		cur, all, out []string
	}
	kinds := []*kind{
		{spec: h.KexAlgorithms, cur: base.KeyExchanges(), all: universe.KeyExchanges()},
		{spec: h.Ciphers, cur: base.Ciphers(), all: universe.Ciphers()},
		{spec: h.MACs, cur: base.MACs(), all: universe.MACs()},
		{spec: h.HostKeyAlgorithms, cur: base.HostKeys(), all: universe.HostKeys()},
	}
	// Everything the library implements, to tell "not allowed by this
	// profile" (an error) from "not implemented here" (ignored).
	c, f := algo.Compat(), algo.FIPS()
	known := slices.Concat(c.KeyExchanges(), c.Ciphers(), c.MACs(), c.HostKeys(),
		f.KeyExchanges(), f.Ciphers(), f.MACs(), f.HostKeys())
	needLegacy := false
	for _, k := range kinds {
		if k.spec == "" {
			continue
		}
		out, err := applySpec(k.spec, k.cur, k.all, known)
		if err != nil {
			return algo.Profile{}, err
		}
		k.out = out
		for _, a := range out {
			if algo.IsLegacy(a) {
				needLegacy = true
			}
		}
	}
	if needLegacy && base.Name() == algo.NameModern {
		// The lists were computed from the modern defaults; only the
		// profile that may contain them changes. Kinds the config does not
		// mention keep the modern lists: "+ssh-rsa" must not also enable
		// CBC ciphers.
		base = algo.Compat()
		for _, k := range kinds {
			if k.out == nil {
				k.out = k.cur
			}
		}
	}
	return base.Override(kinds[0].out, kinds[1].out, kinds[2].out, kinds[3].out)
}

// applySpec evaluates one algorithm list against the current list cur;
// names are expanded against all (the universe of usable algorithms).
func applySpec(spec string, cur, all, known []string) ([]string, error) {
	mode := byte(0)
	if strings.ContainsAny(spec[:1], "+-^") {
		mode, spec = spec[0], spec[1:]
	}
	var items []string
	for _, pat := range strings.Split(spec, ",") {
		pat = strings.TrimSpace(pat)
		if pat == "" {
			continue
		}
		if mode != '-' && !strings.ContainsAny(pat, "*?") && slices.Contains(known, pat) && !slices.Contains(all, pat) {
			return nil, fmt.Errorf("config: algorithm %q is not allowed by the profile", pat)
		}
		for _, a := range all {
			if wildcard(pat, a) && !slices.Contains(items, a) {
				items = append(items, a)
			}
		}
	}
	var out []string
	switch mode {
	case '+':
		out = slices.Clone(cur)
		for _, a := range items {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	case '-':
		out = slices.DeleteFunc(slices.Clone(cur), func(a string) bool {
			for _, pat := range strings.Split(spec, ",") {
				if wildcard(strings.TrimSpace(pat), a) {
					return true
				}
			}
			return false
		})
	case '^':
		out = items
		for _, a := range cur {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	default:
		out = items
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("config: algorithm list %q leaves no usable algorithm", spec)
	}
	return out, nil
}
