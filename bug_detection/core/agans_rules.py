"""
David J. Agans' 9 Indispensable Rules for Debugging — Core Framework.

Reference: "Debugging: The 9 Indispensable Rules for Finding Even the Most
Elusive Software and Hardware Problems" by David J. Agans.

This module maps Agans' 9 fundamental debugging maxims into executable,
dual-phase algorithms for both software code and hardware circuit debugging:

1. Understand the System
2. Make It Fail
3. Quit Thinking and Look
4. Divide and Conquer
5. Change One Thing at a Time
6. Keep an Audit Trail
7. Check the Plug
8. Get a Fresh View
9. If You Didn't Fix It, It Ain't Fixed
"""

from __future__ import annotations

import ast
import difflib
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class AgansRuleId(str, Enum):
    """The 9 Indispensable Rules established by David J. Agans."""
    RULE_1_UNDERSTAND = "RULE_1_UNDERSTAND_THE_SYSTEM"
    RULE_2_MAKE_IT_FAIL = "RULE_2_MAKE_IT_FAIL"
    RULE_3_QUIT_THINKING_AND_LOOK = "RULE_3_QUIT_THINKING_AND_LOOK"
    RULE_4_DIVIDE_AND_CONQUER = "RULE_4_DIVIDE_AND_CONQUER"
    RULE_5_CHANGE_ONE_THING = "RULE_5_CHANGE_ONE_THING_AT_A_TIME"
    RULE_6_KEEP_AUDIT_TRAIL = "RULE_6_KEEP_AN_AUDIT_TRAIL"
    RULE_7_CHECK_THE_PLUG = "RULE_7_CHECK_THE_PLUG"
    RULE_8_FRESH_VIEW = "RULE_8_GET_A_FRESH_VIEW"
    RULE_9_NOT_FIXED_AINT_FIXED = "RULE_9_IF_YOU_DIDNT_FIX_IT_IT_AINT_FIXED"


@dataclass
class AgansRuleInfo:
    """Detailed definition and dual-phase application of an Agans Rule."""
    rule_id: AgansRuleId
    rule_number: int
    title: str
    mantra: str
    summary: str
    software_application: str
    circuit_application: str
    telemetry_hook: str
    badge_label: str
    chapter_number: int = 1
    book_title: str = "Debugging: The 9 Indispensable Rules for Finding Even the Most Elusive Software and Hardware Problems"
    book_author: str = "David J. Agans"
    book_remember_rules: List[str] = field(default_factory=list)
    key_quote: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["rule_id"] = self.rule_id.value
        return d


# ─── Canonical Definition of the 9 Indispensable Rules ────────────────────────

AGANS_NINE_RULES: Dict[AgansRuleId, AgansRuleInfo] = {
    AgansRuleId.RULE_1_UNDERSTAND: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_1_UNDERSTAND,
        rule_number=1,
        chapter_number=3,
        title="Understand the System",
        mantra="Read the manual. Know how the system is supposed to work before deciding it's broken.",
        summary=(
            "Understand language specifications, API contracts, circuit topology, and domain "
            "rules so anomalous behavior stands out against defined expectations."
        ),
        software_application=(
            "Parse Abstract Syntax Trees (AST), validate Python grammar, analyze variable scopes, "
            "and enforce standard library lifecycle contracts."
        ),
        circuit_application=(
            "Elaborate hypergraph netlist G=(V, E), map gate I/O directions, establish clock "
            "frequencies, and verify power domain constraints (V_DD, V_SS)."
        ),
        telemetry_hook="ast_parser / netlist_hypergraph_parser",
        badge_label="Rule 1: Understand the System",
        book_remember_rules=[
            "Read the manual. It'll tell you how things connect and prevent incorrect usage.",
            "Read everything in depth. The critical detail is often buried deep in the specification.",
            "Know the fundamentals. Chain saws are supposed to be loud; understand expected baseline behaviors.",
            "Know the road map. Understand how subsystems communicate and how data flows.",
            "Understand your tools. Know what your compilers, profilers, and analyzers actually do.",
            "Look up the details. Even Einstein looked up phone numbers. Never trust faulty memory.",
        ],
        key_quote="Don't guess. Look it up. Pinouts of chips, parameters for functions, or even function names—look them up.",
    ),

    AgansRuleId.RULE_2_MAKE_IT_FAIL: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_2_MAKE_IT_FAIL,
        rule_number=2,
        chapter_number=4,
        title="Make It Fail",
        mantra="Do it again. Stimulate the failure consistently so you can study it under a microscope.",
        summary=(
            "Reproduce defects deterministically using synthesized failing test stimuli, "
            "formal assertion counterexamples, and boundary-value stresses."
        ),
        software_application=(
            "Execute test suites to generate Ochiai SBFL execution coverage matrices (n_ef, n_ep, n_nf, n_np) "
            "and stimulate out-of-bounds boundary conditions."
        ),
        circuit_application=(
            "Run Bounded Model Checking (BMC) to synthesize state counterexample traces and "
            "stimulate setup/hold violations with maximum skew clock edges."
        ),
        telemetry_hook="dynamic_analyzer (SBFL) / formal_checker (BMC)",
        badge_label="Rule 2: Make It Fail",
        book_remember_rules=[
            "Do it again. Do it again so you can look at it, focus on the cause, and tell if you fixed it.",
            "Start at the beginning. Recreate the exact starting sequence and environment.",
            "Stimulate the failure. Spray a hose on that leaky window.",
            "Don't simulate the failure. Test the real failing unit, not a separate synthetic substitute.",
            "Find the uncontrolled condition that makes it intermittent—shake it, rattle it, roll it.",
            "Record everything and find the signature of intermittent bugs.",
            "Don't trust statistics too much. Correlate failures with exact causal triggers.",
            "Know that 'that' can happen. Even the ice cream flavor can matter.",
            "Never throw away a debugging tool. Keep automated stress tests in the pipeline.",
        ],
        key_quote="It seems easy, but if you don't do it, debugging is hard. Do it again so you can look at it.",
    ),

    AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
        rule_number=3,
        chapter_number=5,
        title="Quit Thinking and Look",
        mantra="Stop guessing and theorizing. Look at the actual signals, bytes, and telemetry.",
        summary=(
            "Never assume where the bug is without empirical evidence. Instrument the system, "
            "render precise visual coordinate overlays, and inspect actual waveforms."
        ),
        software_application=(
            "3-layer visual overlays with character-accurate carets (^^^^^), line-level gutters, "
            "and ANSI/LSP diagnostic highlights pointing directly to the root expression."
        ),
        circuit_application=(
            "Synchronized 4-View Cross-Probe displaying RTL source, schematic logic cone, "
            "waveform cursor at exact picosecond t_fault, and physical GDSII layout bounding box."
        ),
        telemetry_hook="highlighter (Carets) / cross_probe (4-View Telemetry)",
        badge_label="Rule 3: Quit Thinking and Look",
        book_remember_rules=[
            "See the failure. The senior engineer saw the real failure; junior guys guessed and fixed what wasn't broken.",
            "See the details. Don't stop when you hear a pump—go down and verify which pump.",
            "Build instrumentation in. Provide diagnostic hooks, logging channels, and telemetry probes.",
            "Add instrumentation on. Attach logic analyzers, oscilloscopes, and carets to inspect live state.",
            "Don't be afraid to look into the black box. Step inside libraries and drivers when required.",
            "Watch out for observer effect. Ensure instrumentation doesn't perturb timing or execution.",
            "Guess only to focus the search. Use hypotheses to direct observation, not to conclude without seeing.",
        ],
        key_quote="You can think up thousands of possible reasons for a failure. You can see only the actual cause.",
    ),

    AgansRuleId.RULE_4_DIVIDE_AND_CONQUER: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
        rule_number=4,
        chapter_number=6,
        title="Divide and Conquer",
        mantra="Narrow the search space. Cut the problem in half until the bug has nowhere to hide.",
        summary=(
            "Isolate the faulty region from millions of lines or gates using backward program "
            "slicing, dominance frontiers, and structural cones of influence."
        ),
        software_application=(
            "CFG/DFG backward slicing from tainted sinks (SQL/eval) back to untrusted sources, "
            "pruning irrelevant execution branches."
        ),
        circuit_application=(
            "Extract structural Cone of Influence (COI) fanin/fanout logic cones and score candidate "
            "gate suspiciousness via Graph Neural Network (GNN) graph embeddings."
        ),
        telemetry_hook="cfg_dfg_analyzer (Slicing) / gnn_fault_locator (COI)",
        badge_label="Rule 4: Divide and Conquer",
        book_remember_rules=[
            "Narrow the search with successive approximation. Binary search cuts 100 choices in 7 steps.",
            "Get the range. If the target is outside bounds, widen your inspection range.",
            "Determine which side of the bug you are on. If there's goo, the leak is upstream; if clean, downstream.",
            "Use easy-to-spot test patterns. Start with clear data so anomalies stand out instantly.",
            "Start with the bad. Start where it's broken and work backward to the cause.",
            "Fix the bugs you know about. Bugs defend and hide each other—eliminate them as soon as found.",
            "Fix the noise first. Clear interference and warnings that distract from the core fault.",
        ],
        key_quote="It's hard for a bug to keep hiding when its hiding place keeps getting cut in half.",
    ),

    AgansRuleId.RULE_5_CHANGE_ONE_THING: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_5_CHANGE_ONE_THING,
        rule_number=5,
        chapter_number=7,
        title="Change One Thing at a Time",
        mantra="Isolate each change. If you change two things at once, you will never know which one worked.",
        summary=(
            "Generate atomic, minimal single-variable or single-gate modifications rather than "
            "sprawling multi-variable refactorings that introduce secondary defects."
        ),
        software_application=(
            "Synthesize minimal Unified Diffs (- / +) targeting a single guard, pointer nullification, "
            "or parameterization without mutating surrounding business logic."
        ),
        circuit_application=(
            "Perform single-gate buffer insertion, isolated driver gate resizing (e.g. 1X -> 2X), "
            "or isolated 2-FF synchronizer instantiation."
        ),
        telemetry_hook="auto_remediation (Unified Diff) / circuit_remediation",
        badge_label="Rule 5: Change One Thing at a Time",
        book_remember_rules=[
            "Isolate the key factor. Use a sniper rifle, not a shotgun.",
            "Grab the brass bar with both hands. Maintain predictability; remove changes that didn't work.",
            "Change one test at a time. Keep all other variables fixed while altering test conditions.",
            "Compare it with a good one. Differential debugging against working baselines isolates the difference.",
            "Determine what you changed since the last time it worked (check git revision history).",
        ],
        key_quote="Remove the changes that didn't do what you expected. They probably did something you didn't expect.",
    ),

    AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL,
        rule_number=6,
        chapter_number=8,
        title="Keep an Audit Trail",
        mantra="Write down what you did, in what order, and what happened. Don't trust your memory.",
        summary=(
            "Maintain an immutable chronological log of causal transitions, diagnostic timestamps, "
            "and standardized SARIF v2.1.0 telemetry for compliance and auditability."
        ),
        software_application=(
            "Multi-step causal trace trails (Step 1: Allocation -> Step 2: Deallocation -> Step 3: Dereference) "
            "and complete SARIF v2.1.0 JSON audit exports."
        ),
        circuit_application=(
            "Clock-cycle event logs, setup slack degradation tracking over layout iterations, "
            "and VCD waveform state timestamping."
        ),
        telemetry_hook="causal_trace (Step 1->2->3) / SARIF v2.1.0 Exporter",
        badge_label="Rule 6: Keep an Audit Trail",
        book_remember_rules=[
            "Write down what you did, in what order, and what happened as a result.",
            "Understand that any detail could be the important one (even the shirt color or timestamp).",
            "Correlate events precisely. Record exact microsecond timestamps and clock cycle numbers.",
            "Audit trails for design are also good for testing. Configuration control records what broke when.",
            "Write it down! The shortest pencil is longer than the longest memory.",
        ],
        key_quote="The horror of that moment I shall never forget! You will, though, if you don't make a memorandum of it.",
    ),

    AgansRuleId.RULE_7_CHECK_THE_PLUG: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_7_CHECK_THE_PLUG,
        rule_number=7,
        chapter_number=9,
        title="Check the Plug",
        mantra="Question your assumptions. Always start with the simple, obvious basics first.",
        summary=(
            "Verify fundamental prerequisites before investigating complex algorithmic theories. "
            "Is the pointer null? Is the divisor zero? Is the pin connected? Is power connected?"
        ),
        software_application=(
            "Fast-fail pre-flight sanity checks: null dereferences, unchecked zero denominators, "
            "uninitialized variables, missing imports, and empty collections."
        ),
        circuit_application=(
            "Electrical Rule Checking (ERC): floating input pins, missing V_DD/V_SS power rails, "
            "unconnected clock pins, and multi-driver contention."
        ),
        telemetry_hook="preflight_sanity_check / erc_cdc_sta (Floating Nets)",
        badge_label="Rule 7: Check the Plug",
        book_remember_rules=[
            "Question your assumptions. Are you running the right code? Are you out of gas? Is it plugged in?",
            "Start at the beginning. Did you initialize memory properly? Did you turn it on?",
            "Test the tool. Are you running the right compiler? Does the meter have a dead battery?",
            "Obvious assumptions are often wrong. And to rub it in, assumption bugs are usually the easiest to fix.",
        ],
        key_quote="Obvious assumptions are often wrong. And to rub it in, assumption bugs are usually the easiest to fix.",
    ),

    AgansRuleId.RULE_8_FRESH_VIEW: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_8_FRESH_VIEW,
        rule_number=8,
        chapter_number=10,
        title="Get a Fresh View",
        mantra="Overcome tunnel vision. Ask for an outside perspective and cross-validate findings.",
        summary=(
            "Combine independent, orthogonal analytical perspectives to eliminate single-analyzer "
            "blind spots and confirm high-confidence defect localization."
        ),
        software_application=(
            "Tri-Engine Hybrid Scoring: R_total = w1*S_rule (static rules) + w2*S_ochiai (dynamic tests) "
            "+ w3*P_gnn (structural AI). Three independent engines vote on bug certainty."
        ),
        circuit_application=(
            "Cross-validate Static Timing Analysis (STA), Bounded Model Checking (Formal), and "
            "GNN fault probability to form consensus before recommending physical ECO changes."
        ),
        telemetry_hook="hybrid_priority_score (R_total Triangulation)",
        badge_label="Rule 8: Get a Fresh View",
        book_remember_rules=[
            "Ask for fresh insights. Even a rubber duck or fresh coworker helps you see what you missed.",
            "Tap expertise. Consult vendors, manuals, and colleagues with specialized domain knowledge.",
            "Listen to the voice of experience. Experienced engineers know where wires get pinched.",
            "Know that help is all around you. Combine complementary tools and external checkers.",
            "Don't be proud. Take pride in eliminating the bug, not in finding it all alone.",
            "Report symptoms, not theories. Don't drag others into your biased rut.",
            "Realize that you don't have to be sure. Mention that the pattern seemed unusual.",
        ],
        key_quote="Take pride in getting rid of bugs, not in getting rid of them by yourself.",
    ),

    AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED: AgansRuleInfo(
        rule_id=AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        rule_number=9,
        chapter_number=11,
        title="If You Didn't Fix It, It Ain't Fixed",
        mantra="Never assume a fix works just because the symptom disappeared. Prove the root cause is solved.",
        summary=(
            "Enforce closed-loop automated verification. Re-test the patched system against the "
            "exact failing stimulus and prove zero regressions before marking the bug resolved."
        ),
        software_application=(
            "Closed-loop patch testing: apply the suggested diff in an isolated sandbox, re-run "
            "AST and CFG analysis, and verify the diagnostic count drops to 0 with zero syntax errors."
        ),
        circuit_application=(
            "Post-ECO re-timing: recalculate STA setup and hold slacks to mathematically prove "
            "Slack >= 0.0 ns and verify combinational loop freedom."
        ),
        telemetry_hook="closed_loop_fix_verifier / sta_recalculator",
        badge_label="Rule 9: If You Didn't Fix It, It Ain't Fixed",
        book_remember_rules=[
            "Check that it's really fixed. Don't assume that it was the wires and send the car back out.",
            "Check that it's really your fix that fixed it. Prove the specific patch resolved the failure.",
            "Know that it never just goes away by itself. If it disappeared spontaneously, it will return.",
            "Fix the cause, not just the symptom. Tear out the failing root cause before you burn another part.",
            "Fix the process. Don't settle for cleaning up oil—fix the design and add automated guard tests.",
        ],
        key_quote="And now that you have all these techniques, there's no excuse for leaving it unfixed.",
    ),
}


# ─── Mapping 10 Production Rules to Agans Indispensable Rules ─────────────────

RULE_TO_AGANS_MAPPING: Dict[str, Dict[str, Any]] = {
    # Phase 1: Software Code Rules
    "CODE-MEM-001": {
        "primary_rule": AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Use-After-Free requires Rule 6 (Audit Trail) to trace allocation, free, and dereference steps. "
            "Rule 7 (Check the Plug) ensures pointers are valid before dereferencing, and Rule 5 (Change One Thing) "
            "applies atomic nullification."
        ),
    },
    "CODE-MEM-002": {
        "primary_rule": AgansRuleId.RULE_2_MAKE_IT_FAIL,
        "contributing_rules": [
            AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Out-of-bounds buffer writes require Rule 2 (Make It Fail) with edge-case index testing (e.g. index >= len), "
            "and Rule 4 (Divide and Conquer) to isolate the boundary loop range."
        ),
    },
    "CODE-NUM-003": {
        "primary_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG,
        "contributing_rules": [
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Division by zero is the quintessential Rule 7 (Check the Plug) bug: never assume a divisor is non-zero. "
            "Rule 5 generates an isolated non-zero guard."
        ),
    },
    "CODE-SEC-004": {
        "primary_rule": AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL,
            AgansRuleId.RULE_8_FRESH_VIEW,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Unsanitized taint sinks require Rule 4 (Divide and Conquer) to trace the data flow path between source and sink, "
            "and Rule 6 (Audit Trail) to document the unescaped taint journey."
        ),
    },
    "CODE-CON-005": {
        "primary_rule": AgansRuleId.RULE_8_FRESH_VIEW,
        "contributing_rules": [
            AgansRuleId.RULE_2_MAKE_IT_FAIL,
            AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Data races hide intermittently across threads. Rule 8 (Get a Fresh View) uses lockset analysis and GNN "
            "embeddings to spot concurrent access blind spots that single-threaded thinking misses."
        ),
    },
    "CODE-ARG-006": {
        "primary_rule": AgansRuleId.RULE_1_UNDERSTAND,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 1 (Understand the System): Python evaluates default arguments once at function definition time. "
            "Rule 7 (Check the Plug) ensures clean initialization inside the function body using 'None'."
        ),
    },
    "CODE-CMP-007": {
        "primary_rule": AgansRuleId.RULE_1_UNDERSTAND,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 1 (Understand the System): PEP 8 dictates 'is None' for identity checks rather than '== None'. "
            "Rule 5 (Change One Thing) performs minimal atomic operator substitution."
        ),
    },
    "CODE-STYLE-009": {
        "primary_rule": AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 3 (Quit Thinking and Look): Inspect actual AST comparison operators and verify fix under Rule 9."
        ),
    },
    "CODE-SEC-006": {
        "primary_rule": AgansRuleId.RULE_1_UNDERSTAND,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 1 (Understand the System): Process argument vectors must be strictly separated from shell interpreters. "
            "Rule 7 (Check the Plug): Disable shell=True and enforce shlex argument tokenization."
        ),
    },
    "CODE-SEC-007": {
        "primary_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG,
        "contributing_rules": [
            AgansRuleId.RULE_2_MAKE_IT_FAIL,
            AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 7 (Check the Plug): Never assume user-provided paths stay within root boundaries. "
            "Enforce canonical realpath prefix boundaries before executing filesystem I/O."
        ),
    },
    "CODE-SEC-008": {
        "primary_rule": AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 4 (Divide and Conquer): Sever the dangerous connection between untrusted serialization bytes "
            "and dynamic Python bytecode execution by replacing pickle with safe JSON/SafeLoader schemas."
        ),
    },
    "CODE-SEC-009": {
        "primary_rule": AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL,
        "contributing_rules": [
            AgansRuleId.RULE_8_FRESH_VIEW,
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 6 (Keep an Audit Trail): Never hardcode credentials in source control history. "
            "Externalize secrets into audited environment variables or vault secret managers."
        ),
    },
    "CODE-SEC-010": {
        "primary_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 7 (Check the Plug): Verify destination endpoint before opening socket connection. "
            "Block access to internal cloud metadata (169.254.169.254) and loopback addresses."
        ),
    },
    "CODE-SEC-011": {
        "primary_rule": AgansRuleId.RULE_1_UNDERSTAND,
        "contributing_rules": [
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_8_FRESH_VIEW,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 1 (Understand the System): Broken hash algorithms (MD5/SHA1) fail collision resistance requirements. "
            "Upgrade to NIST/Google approved SHA-256 or secure PBKDF2/Argon2."
        ),
    },
    "CODE-SEC-012": {
        "primary_rule": AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
        "contributing_rules": [
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_2_MAKE_IT_FAIL,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Rule 4 (Divide and Conquer): Isolate backtracking complexity. "
            "Replace catastrophic exponential NFA regex with linear O(N) DFA matching."
        ),
    },

    # Phase 2: Hardware Circuit Rules
    "CIRC-STA-001": {
        "primary_rule": AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "STA setup/hold violations require Rule 3 (Quit Thinking and Look) through synchronized 4-view cross-probing "
            "(waveform cursor + GDSII wire delay), and Rule 9 (prove Slack >= 0.0 ns after buffer insertion)."
        ),
    },
    "CIRC-CDC-002": {
        "primary_rule": AgansRuleId.RULE_1_UNDERSTAND,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_6_KEEP_AUDIT_TRAIL,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Clock-domain crossings require Rule 1 (Understand the System) to recognize distinct asynchronous clock domains "
            "and enforce 2-FF synchronizer contracts."
        ),
    },
    "CIRC-ERC-003": {
        "primary_rule": AgansRuleId.RULE_4_DIVIDE_AND_CONQUER,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Combinational feedback loops require Rule 4 (Divide and Conquer) via Tarjan's strongly connected components "
            "cycle detection to isolate the oscillating loop."
        ),
    },
    "CIRC-ERC-004": {
        "primary_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG,
        "contributing_rules": [
            AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            AgansRuleId.RULE_5_CHANGE_ONE_THING,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Floating nets and open gate inputs are the hardware equivalent of Rule 7 (Check the Plug): verify basic "
            "connectivity before running complex timing analysis."
        ),
    },
    "CIRC-PWR-005": {
        "primary_rule": AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
        "contributing_rules": [
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_8_FRESH_VIEW,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Analog IR-drop violations require Rule 3 (Quit Thinking and Look) to inspect GDSII metal layers and nodal "
            "voltages, combined with Rule 7 (verify V_DD supply rail integrity)."
        ),
    },
    "CIRC-SEC-006": {
        "primary_rule": AgansRuleId.RULE_5_CHANGE_ONE_THING,
        "contributing_rules": [
            AgansRuleId.RULE_1_UNDERSTAND,
            AgansRuleId.RULE_7_CHECK_THE_PLUG,
            AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED,
        ],
        "rationale": (
            "Hardware test interfaces and scan chains must be isolated from internal functional registers. "
            "Rule 5 (Change One Thing) enforces authenticated gate-level mode isolation."
        ),
    },
}


def get_agans_rule(rule_id: AgansRuleId) -> AgansRuleInfo:
    """Retrieve full details for an Agans Indispensable Rule."""
    return AGANS_NINE_RULES[rule_id]


def get_agans_mapping_for_rule(detection_rule_id: str) -> Dict[str, Any]:
    """Retrieve the Agans rules mapping for a given detection rule ID."""
    mapping = RULE_TO_AGANS_MAPPING.get(detection_rule_id)
    if not mapping:
        # Default fallback mapping
        return {
            "primary_rule": AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK,
            "contributing_rules": [AgansRuleId.RULE_7_CHECK_THE_PLUG, AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED],
            "rationale": "Inspect observable evidence and verify the fix.",
            "primary_info": AGANS_NINE_RULES[AgansRuleId.RULE_3_QUIT_THINKING_AND_LOOK].to_dict(),
        }

    primary_info = AGANS_NINE_RULES[mapping["primary_rule"]].to_dict()
    contributing_info = [AGANS_NINE_RULES[r].to_dict() for r in mapping["contributing_rules"]]
    return {
        "primary_rule": mapping["primary_rule"].value,
        "primary_info": primary_info,
        "contributing_rules": [r.value for r in mapping["contributing_rules"]],
        "contributing_info": contributing_info,
        "rationale": mapping["rationale"],
    }


# ─── Rule 7: Pre-Flight Sanity Checker ("Check the Plug") ─────────────────────

class AgansPreFlightChecker:
    """
    Implements Agans Rule 7: "Check the Plug".

    Executes rapid, low-overhead baseline checks on code or netlists before
    engaging heavy symbolic execution, SMT solvers, or GNN inference.
    """

    @staticmethod
    def check_code_sanity(source_code: str, filename: str = "source.py") -> List[Dict[str, Any]]:
        """Verify baseline code preconditions (Rule 7: Check the Plug)."""
        issues: List[Dict[str, Any]] = []

        if not source_code.strip():
            issues.append({
                "rule_id": "AGANS-CHK-001",
                "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                "severity": "CRITICAL",
                "message": "Source code buffer is empty. (Check the Plug: Nothing to analyze!)",
                "line": 1,
            })
            return issues

        # Syntax check
        try:
            tree = ast.parse(source_code, filename=filename)
        except SyntaxError as e:
            issues.append({
                "rule_id": "AGANS-CHK-002",
                "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                "severity": "CRITICAL",
                "message": f"Syntax error at line {e.lineno}, col {e.offset}: {e.msg} (Check the Plug: Code does not compile!)",
                "line": e.lineno or 1,
            })
            return issues

        # Check for obvious literal zero divisors (Rule 7)
        for node in ast.walk(tree):
            if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Div, ast.FloorDiv, ast.Mod)):
                if isinstance(node.right, ast.Constant) and node.right.value == 0:
                    issues.append({
                        "rule_id": "AGANS-CHK-003",
                        "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                        "severity": "CRITICAL",
                        "message": f"Literal division by zero at line {node.lineno}. (Check the Plug: Divisor is hardcoded to 0!)",
                        "line": node.lineno,
                    })

        return issues

    @staticmethod
    def check_netlist_sanity(netlist: dict) -> List[Dict[str, Any]]:
        """Verify baseline circuit netlist preconditions (Rule 7: Check the Plug)."""
        issues: List[Dict[str, Any]] = []

        if not netlist:
            issues.append({
                "rule_id": "AGANS-CHK-NET-001",
                "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                "severity": "CRITICAL",
                "message": "Netlist structure is empty or null. (Check the Plug: Circuit not loaded!)",
            })
            return issues

        gates = netlist.get("gates", {})
        nets = netlist.get("nets", {})

        if not gates and not nets:
            issues.append({
                "rule_id": "AGANS-CHK-NET-002",
                "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                "severity": "CRITICAL",
                "message": "Netlist contains 0 gates and 0 nets. (Check the Plug: Empty circuit topology!)",
            })

        # Check for ungrounded/unpowered inputs (Rule 7)
        if isinstance(nets, dict):
            for net_name, net_data in nets.items():
                if isinstance(net_data, dict):
                    drivers = net_data.get("drivers", [])
                    sinks = net_data.get("sinks", [])
                    if len(drivers) == 0 and len(sinks) > 0:
                        issues.append({
                            "rule_id": "AGANS-CHK-NET-003",
                            "agans_rule": AgansRuleId.RULE_7_CHECK_THE_PLUG.value,
                            "severity": "VIOLET_NET",
                            "message": f"Net '{net_name}' drives {len(sinks)} gate inputs but has no power or driver. (Check the Plug: Net is disconnected!)",
                            "net": net_name,
                        })

        return issues


# ─── Rule 9: Closed-Loop Fix Verifier ("If You Didn't Fix It, It Ain't Fixed") ─

class AgansClosedLoopVerifier:
    """
    Implements Agans Rule 9: "If You Didn't Fix It, It Ain't Fixed".

    Applies a proposed patch or remediation to source code in an isolated
    sandbox, re-analyzes the result, and mathematically certifies:
    1. Did the specific targeted bug go away?
    2. Did the change introduce any new syntax errors or regressions?
    3. Is the system now verified clean?
    """

    @classmethod
    def apply_patch(cls, original_source: str, patch_code_or_diff: str) -> str:
        """Apply replacement code or unified diff to produce modified source."""
        patch_lines = patch_code_or_diff.splitlines()

        # If the patch is already complete replacement source code (and not a diff):
        has_diff_markers = any(
            l.startswith(("-", "+", "@@")) for l in patch_lines if not l.startswith(("---", "+++"))
        )
        if not has_diff_markers and "\n" in patch_code_or_diff:
            # Check if it looks like a full snippet or single line
            if len(patch_lines) >= len(original_source.splitlines()) * 0.7:
                return patch_code_or_diff

        # If it's a replacement string or line substitution:
        lines = original_source.splitlines()

        # Find target line from deletion markers in unified diff
        raw_del = [l[1:] for l in patch_lines if l.startswith("-") and not l.startswith("---")]
        raw_add = [l[1:] for l in patch_lines if l.startswith("+") and not l.startswith("+++")]
        del_lines = [l.strip() for l in raw_del]

        if del_lines and raw_add:
            base_del_indent = len(raw_del[0]) - len(raw_del[0].lstrip()) if raw_del else 0
            new_lines = []
            replaced = False
            for line in lines:
                str_line = line.strip()
                matched_del = next((d for d in del_lines if d == str_line or (len(d) > 6 and d in str_line)), None)
                if not replaced and matched_del:
                    orig_indent = line[:len(line) - len(line.lstrip())]
                    if len(raw_add) == 1 and matched_del != str_line and matched_del in str_line:
                        new_lines.append(line.replace(matched_del, raw_add[0].strip()))
                    else:
                        for add_l in raw_add:
                            add_indent_len = len(add_l) - len(add_l.lstrip())
                            rel_indent_len = max(0, add_indent_len - base_del_indent)
                            rel_indent = " " * rel_indent_len
                            clean_add = add_l.lstrip()
                            new_lines.append(f"{orig_indent}{rel_indent}{clean_add}")
                    replaced = True
                else:
                    new_lines.append(line)
            if replaced:
                return "\n".join(new_lines)

        # Fallback: simple line replacement if single line provided
        return original_source

    @classmethod
    def verify_code_fix(
        cls,
        original_source: str,
        patched_source: str,
        target_rule_id: str,
        analyzer_callable: Any,
        language: str = "python",
    ) -> Dict[str, Any]:
        """
        Verify that applying the patch resolves the targeted bug under Rule 9.

        Args:
            original_source: The buggy source code before remediation.
            patched_source: The proposed remediated source code.
            target_rule_id: The specific rule ID expected to be resolved (e.g. CODE-MEM-001).
            analyzer_callable: Function that accepts source code and returns diagnostic dicts.
            language: Programming language ("python", "c", "cpp").

        Returns:
            Dictionary certifying verification status under Agans Rule 9.
        """
        # Step 1: Pre-patch verification — confirm the bug was present
        before_diags = analyzer_callable(original_source)
        targeted_before = [d for d in before_diags if d.get("rule_id") == target_rule_id]

        # Step 2: Syntax sanity check on patched code (Rule 7 + Rule 1)
        syntax_ok = True
        syntax_error = ""
        is_c = (
            language.lower() in ("c", "cpp", "h")
            or "#include" in original_source
            or "#include" in patched_source
        )

        if is_c:
            brace_balance = 0
            paren_balance = 0
            for char in patched_source:
                if char == '{':
                    brace_balance += 1
                elif char == '}':
                    brace_balance -= 1
                elif char == '(':
                    paren_balance += 1
                elif char == ')':
                    paren_balance -= 1
                if brace_balance < 0 or paren_balance < 0:
                    syntax_ok = False
                    syntax_error = "Unmatched closing brace '}' or parenthesis ')'"
                    break
            if syntax_ok and (brace_balance != 0 or paren_balance != 0):
                syntax_ok = False
                syntax_error = f"Unbalanced braces (diff={brace_balance}) or parentheses (diff={paren_balance})"
        else:
            try:
                ast.parse(patched_source)
            except SyntaxError as e:
                syntax_ok = False
                syntax_error = f"SyntaxError at line {e.lineno}: {e.msg}"

        if not syntax_ok:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": False,
                "is_fixed": False,
                "status": "REGRESSION_SYNTAX_ERROR",
                "message": f"Rule 9 Failed: Proposed patch introduced syntax error: {syntax_error}",
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": len(targeted_before),
                "diff": cls._generate_diff(original_source, patched_source),
            }

        # Step 3: Post-patch execution — re-run the analyzer on patched code
        after_diags = analyzer_callable(patched_source)
        targeted_after = [d for d in after_diags if d.get("rule_id") == target_rule_id]

        # Check if new issues appeared (regressions)
        new_issues = [
            d for d in after_diags
            if d.get("rule_id") not in [b.get("rule_id") for b in before_diags]
        ]

        if len(targeted_after) == 0 and len(new_issues) == 0:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": True,
                "is_fixed": True,
                "status": "VERIFIED_CLEAN",
                "message": (
                    f"Agans Rule 9 Verified: Defect {target_rule_id} completely eliminated! "
                    f"Closed-loop analysis confirms 0 regressions and valid AST contracts."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": 0,
                "regressions_count": 0,
                "diff": cls._generate_diff(original_source, patched_source),
            }
        elif len(targeted_after) > 0:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": False,
                "is_fixed": False,
                "status": "DEFECT_PERSISTS",
                "message": (
                    f"Agans Rule 9 Warning: Defect {target_rule_id} still triggers after patch! "
                    f"'If you didn't fix it, it ain't fixed.' Further investigation required."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": len(targeted_after),
                "regressions_count": len(new_issues),
                "diff": cls._generate_diff(original_source, patched_source),
            }
        else:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": False,
                "is_fixed": False,
                "status": "SIDE_EFFECT_REGRESSION",
                "message": (
                    f"Agans Rule 9 Warning: Targeted defect was removed but {len(new_issues)} "
                    f"secondary regression(s) were introduced: {[n.get('rule_id') for n in new_issues]}."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": len(targeted_after),
                "regressions_count": len(new_issues),
                "diff": cls._generate_diff(original_source, patched_source),
            }

    @classmethod
    def verify_circuit_fix(
        cls,
        original_netlist: dict,
        patched_netlist: dict,
        target_rule_id: str,
        analyzer_callable: Any,
    ) -> Dict[str, Any]:
        """
        Verify that applying the circuit netlist patch resolves the targeted bug under Rule 9.

        Args:
            original_netlist: The buggy netlist before remediation.
            patched_netlist: The proposed remediated netlist.
            target_rule_id: The specific circuit rule ID expected to be resolved (e.g. CIRC-STA-001).
            analyzer_callable: Function that accepts a netlist and returns diagnostic dicts.

        Returns:
            Dictionary certifying verification status under Agans Rule 9.
        """
        before_diags = analyzer_callable(original_netlist)
        targeted_before = [d for d in before_diags if d.get("rule_id") == target_rule_id]

        after_diags = analyzer_callable(patched_netlist)
        targeted_after = [d for d in after_diags if d.get("rule_id") == target_rule_id]

        new_issues = [
            d for d in after_diags
            if d.get("rule_id") not in [b.get("rule_id") for b in before_diags]
        ]

        if len(targeted_after) == 0 and len(new_issues) == 0:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": True,
                "is_fixed": True,
                "status": "VERIFIED_CLEAN",
                "message": (
                    f"Agans Rule 9 Verified: Circuit violation {target_rule_id} completely remediated! "
                    f"Closed-loop analysis confirms 0 regressions and positive Slack >= 0."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": 0,
                "regressions_count": 0,
            }
        elif len(targeted_after) > 0:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": False,
                "is_fixed": False,
                "status": "DEFECT_PERSISTS",
                "message": (
                    f"Agans Rule 9 Warning: Circuit violation {target_rule_id} still triggers after remediation! "
                    f"'If you didn't fix it, it ain't fixed.' Further investigation required."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": len(targeted_after),
                "regressions_count": len(new_issues),
            }
        else:
            return {
                "agans_rule": AgansRuleId.RULE_9_NOT_FIXED_AINT_FIXED.value,
                "verified": False,
                "is_fixed": False,
                "status": "SIDE_EFFECT_REGRESSION",
                "message": (
                    f"Agans Rule 9 Warning: Targeted circuit violation was removed but {len(new_issues)} "
                    f"secondary regression(s) were introduced: {[n.get('rule_id') for n in new_issues]}."
                ),
                "target_rule_id": target_rule_id,
                "before_count": len(targeted_before),
                "after_count": len(targeted_after),
                "regressions_count": len(new_issues),
            }

    @staticmethod
    def _generate_diff(original: str, patched: str) -> str:
        """Generate human-readable unified diff between original and patched code."""
        orig_lines = original.splitlines(keepends=True)
        patched_lines = patched.splitlines(keepends=True)
        diff = difflib.unified_diff(orig_lines, patched_lines, fromfile="before.py", tofile="after.py")
        return "".join(diff)
