# TODO

## Performance / Next Release

- [x] **Upgrade ordinary domain block rules from linear regex scanning to an O(1) suffix hash map (`map[string]struct{}`)**
  - **Context**: Currently `limiter/rule.go` (`CheckDomainRule`) linearly evaluates every compiled `*regexp.Regexp` from `api/panel/node.go` (`normalizeDomainRule`) on each connection / UDP target check. With 1,100+ Xboard domain block rules, an unmatched lookup costs ~0.6–1.8 ms on a 1-vCPU E5-2683 v4 node.
  - **Plan**:
    - Split plain domain suffix rules (`example.com`, `*.example.com`, `domain:example.com`) into a lowercase suffix map `map[string]struct{}` (walking domain labels from full host down to eTLD+1 in O(1) per label, ~100 ns total).
    - Keep only explicit `regexp:` rules on the compiled `[]*regexp.Regexp` slice.
    - Keep `SnapshotRules()` / `RestoreRules()` and unit tests (`limiter/rule_test.go`, `api/panel/rule_test.go`) covering exact, subdomain, non-suffix, trailing-dot, case-insensitive, and explicit `regexp:` matching, plus a benchmark comparing regex vs suffix-map lookup for 1,200 rules.
