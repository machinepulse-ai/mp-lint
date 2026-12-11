# Acknowledgments & Open-Source Attributions

`mp-lint` stands on the shoulders of an extraordinary open-source static-analysis, security, and AI-engineering community. We gratefully acknowledge and thank the authors and contributors of the following projects whose ideas, libraries, and design patterns directly inspired or power parts of `mp-lint`:

## Core Dependencies & Engines

| Project | License | Role / Inspiration in `mp-lint` |
| :--- | :--- | :--- |
| **[ast-grep/ast-grep](https://github.com/ast-grep/ast-grep)** (Herrington Darkholme et al.) | MIT | Tree-sitter structural AST pattern matching engine optionally invoked by `mp-lint` for embedded and user-authored `kind: ast-grep` rules. |
| **[go-yaml/yaml (`gopkg.in/yaml.v3`)](https://github.com/go-yaml/yaml)** | MIT / Apache-2.0 | YAML parsing and serialization for custom rule packs, layer boundaries, and configuration files. |
| **[Go Standard Library (`go/ast`, `go/parser`, `go/token`)](https://go.dev/)** | BSD-3-Clause | Native zero-dependency Go AST and lexical comment parsing for sub-second deterministic checks. |

## Open-Source AI Code Quality & Security Inspiration

| Project | License | Ideas & Patterns We Learned From |
| :--- | :--- | :--- |
| **[fatelei/ai-code-dictator](https://github.com/fatelei/ai-code-dictator)** | Apache-2.0 | Pioneering AST-based code review enforcement specifically designed to hold AI-generated code to strict engineering invariants. |
| **[gitleaks/gitleaks](https://github.com/gitleaks/gitleaks)** | MIT | Client-side secret detection patterns and trusted user-level `~/.config/mp-lint/.gitleaks.toml` allowlist compatibility so sensitive tokens are scrubbed locally before any semantic judge call. |
| **[bhvbhushan/vibecop](https://github.com/bhvbhushan/vibecop)** | MIT | Multi-language `ast-grep` AI test-slop rules and real-time `PostToolUse` coding-agent hook integration patterns. |
| **[flamehaven01/AI-SLOP-Detector](https://github.com/flamehaven01/AI-SLOP-Detector)** | MIT | Hollow implementation detection (stubs, placeholder panics, fake success handlers) and structured anti-gaming Agent Work-Order protocols (`HARD-STOP` + `VERIFY` + file fingerprints). |
| **[scanaislop/aislop](https://github.com/scanaislop/aislop)** | MIT | Deterministic multi-language AI-slop scanning, declarative cross-layer architecture boundaries, and hallucinated-import verification against repository manifests. |
| **[peteromallet/desloppify](https://github.com/peteromallet/desloppify)** | Open Source | Hybrid deterministic AST + subjective semantic quality feedback loop design. |
| **[skew202/antislop](https://github.com/skew202/antislop)** | Open Source | MECE static taxonomy of AI stubs, hedging, and silent deferrals that avoid duplicating native language linters. |
| **[pganalyze/libpg_query](https://github.com/pganalyze/libpg_query)** | BSD-3-Clause | SQL AST governance philosophy demonstrating how real parser ASTs eliminate brittle regex SQL checks. |

## Research Foundations

- **Karpo Research — System 1 + System 2 & Probabilistic Decision Models**:
  - [*Karpo-browser: An Accurate, Fast and Economical System 1 + System 2 Browser Agent*](https://karpo.ai/blog/karpo-browser)
  - [*Karpo Decision 31B: A Fast, Accurate Multimodal Decision Model*](https://karpo.ai/blog/karpo-decision-31b)
  - Inspired our System 1 + System 2 architecture: fast deterministic static filters paired with single-forward-pass `noul` probabilistic decision-model judging (System 1), feeding structured work-orders back to your coding agent (System 2).

## Open-Source Benchmark Repositories

Our public evaluation methodology evaluates `mp-lint` against real, publicly archived pull requests from active open-source projects (Go, Python, TypeScript) to measure genuine pre-review defect detection and post-merge false-positive rates transparently. We thank all maintainers and contributors of those upstream repositories for making real engineering review history openly inspectable.

---

If we missed an attribution or license detail, please open an issue or pull request — we take proper open-source credit seriously.
