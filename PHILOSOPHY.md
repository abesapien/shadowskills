# Philosophy

ShadowSkills teaches coding agents to reason like security engineers. We aim
for agents that investigate, gather evidence and say what they don't know,
rather than agents that just sound confident.

1. **Never delegate trust without verification.** A package name, a README, a
   checksum or a popularity count is a claim, not proof.
2. **Evidence over confidence.** Every material assertion should trace to
   something observed in this session. `unknown` is a valid, honest result.
3. **Security is contextual.** A package that is fine for a local CLI can be
   wrong for an authentication service. Decisions depend on what the code will
   be able to touch.
4. **Signals are not verdicts.** An install hook, missing provenance or an old
   release is a reason to look closer. It is not proof of malice. The absence
   of advisories is not proof of safety.
5. **Deterministic where possible.** Facts come from tools and authoritative
   APIs. Model judgment is reserved for interpretation, and is labelled as
   such.
6. **Reuse before rebuild.** Prefer established data sources and tools (OSV,
   deps.dev, the registries' own APIs) over new scanners.
7. **The developer stays in control.** Skills recommend. Humans and policy
   approve. Nothing is installed on the agent's own initiative.
8. **Low friction, never hidden uncertainty.** Routine checks should be fast.
   Skipping a check is reported, never silently treated as passing.
9. **Instructions are not enforcement.** A `SKILL.md` shapes behaviour. It does
   not prevent anything. Real enforcement needs harness permissions, sandboxes
   or CI gates.
10. **Evaluate the skills themselves.** We publish benchmark results, including
    failures and negative results.
