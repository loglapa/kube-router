package netpol

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	v1core "k8s.io/api/core/v1"
	"k8s.io/klog/v2"
)

// deferAcceptComment identifies the copies of the deferred ACCEPT in the built-in chains, so it must stay stable and
// must not contain the comment of the inline ACCEPT in ensureExplicitAccept.
const deferAcceptComment = "rule to ACCEPT traffic that complies with network policies after the KUBE chains"

func deferAcceptSpec() []string {
	return []string{"-m", "comment", "--comment", deferAcceptComment,
		"-m", "mark", "--mark", "0x20000/0x20000", "-j", "ACCEPT"}
}

func isDeferAcceptRule(rule string) bool {
	return strings.HasPrefix(rule, "-A ") && strings.Contains(rule, ` --comment "`+deferAcceptComment+` - `)
}

// dropInlineAccept removes the inline ACCEPT of kube-router's own chains from a saved table, which is how a restore
// that declares those chains leaves them without it.
func dropInlineAccept(table *bytes.Buffer) {
	spec := strings.Join(inlineAcceptSpec(), " ")
	lines := strings.Split(table.String(), "\n")
	table.Reset()
	for i, line := range lines {
		if i == len(lines)-1 && line == "" {
			break
		}
		if isInlineAcceptRule(line, spec) {
			continue
		}
		table.WriteString(line + "\n")
	}
}

func isInlineAcceptRule(line, spec string) bool {
	for _, chain := range defaultChains {
		if strings.HasPrefix(line, "-A "+chain+" ") && strings.HasSuffix(strings.TrimRight(line, " "), " "+spec) {
			return true
		}
	}
	return false
}

// jumpTarget returns the -j target of an iptables rule line, ignoring anything inside quoted comments.
func jumpTarget(rule string) string {
	var unquoted strings.Builder
	quoted := false
	for i := 0; i < len(rule); i++ {
		switch c := rule[i]; {
		case c == '\\' && quoted:
			i++
		case c == '"':
			quoted = !quoted
		case !quoted:
			unquoted.WriteByte(c)
		}
	}
	fields := strings.Fields(unquoted.String())
	for i := 1; i < len(fields); i++ {
		if fields[i-1] == "-j" {
			return fields[i]
		}
	}
	return ""
}

// deferAcceptPosition returns where the deferred ACCEPT goes in a built-in chain listing (iptables -S): right after
// the last rule that jumps to a KUBE-* chain. Positions count the rules that remain once our own copies are deleted,
// which is how ensureRuleAtPosition numbers them.
func deferAcceptPosition(listing []string) int {
	count, last := 0, 0
	for _, rule := range listing {
		if !strings.HasPrefix(rule, "-A ") || isDeferAcceptRule(rule) {
			continue
		}
		count++
		if strings.HasPrefix(jumpTarget(rule), "KUBE-") {
			last = count
		}
	}
	return last + 1
}

// ensureDeferredAccept puts the ACCEPT for packets marked 0x20000 into INPUT, FORWARD and OUTPUT after the last jump
// to a KUBE-* chain, so chains such as kube-proxy's still see policy-compliant traffic. It reports whether all three
// are in place; only then may the inline ACCEPT in kube-router's own chains go.
func (npc *NetworkPolicyControllerIptables) ensureDeferredAccept(family v1core.IPFamily) bool {
	placed := true
	for builtinChain := range defaultChains {
		rules, err := npc.iptablesCmdHandlers[family].List("filter", builtinChain)
		if err == nil {
			err = npc.ensureRuleAtPosition(family, builtinChain, deferAcceptPosition(rules), deferAcceptSpec())
		}
		if err != nil {
			klog.Errorf("failed to place the deferred ACCEPT in %s for %s, keeping the inline ACCEPT: %v",
				builtinChain, family, err)
			placed = false
		}
	}
	return placed
}

// removeDeferredAcceptOnce deletes the copies a run with --netpol-defer-accept left behind. It runs after a restore
// has put the inline ACCEPT back, and stops running once it succeeded.
func (npc *NetworkPolicyControllerIptables) removeDeferredAcceptOnce() {
	if npc.deferAccept || npc.deferAcceptRemoved {
		return
	}
	if err := npc.removeDeferredAccept(); err != nil {
		klog.Errorf("failed to remove the deferred ACCEPT rules, retrying after the next sync: %v", err)
		return
	}
	npc.deferAcceptRemoved = true
}

// removeDeferredAccept deletes our copies from the built-in chains by full specification, one --noflush restore per
// IP family.
func (npc *NetworkPolicyControllerIptables) removeDeferredAccept() error {
	var errs []error
	for family, handler := range npc.iptablesCmdHandlers {
		var payload strings.Builder
		for builtinChain := range defaultChains {
			rules, err := handler.List("filter", builtinChain)
			if err != nil {
				errs = append(errs, fmt.Errorf("list rules in %s chain for %s: %w", builtinChain, family, err))
				continue
			}
			for _, rule := range rules {
				if isDeferAcceptRule(rule) {
					payload.WriteString("-D" + strings.TrimPrefix(rule, "-A") + "\n")
				}
			}
		}
		if payload.Len() == 0 {
			continue
		}
		if err := npc.iptablesSaveRestore[family].Restore("filter",
			[]byte("*filter\n"+payload.String()+"COMMIT\n")); err != nil {
			errs = append(errs, fmt.Errorf("delete deferred ACCEPT rules for %s: %w", family, err))
		}
	}
	return errors.Join(errs...)
}
