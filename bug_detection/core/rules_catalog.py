"""
Production Detection Rule & Highlight Signature Catalog.

Defines the 10-rule catalog spanning Phase 1 (CODE-*) and Phase 2 (CIRC-*)
as specified in Section 5.2 of the AI & Software Bug Detection Blueprint.

Each rule contains:
- Canonical ID, phase, bug category
- Formal detection predicate description
- Highlight color hex and severity tier
- Automated fix strategy
"""

from dataclasses import dataclass, field
from typing import Dict, List


@dataclass
class DetectionRule:
    """A single production detection rule from the catalog."""
    rule_id: str
    phase: str                  # "PHASE_1_CODE" | "PHASE_2_CIRCUIT"
    category: str               # Bug category name
    detection_predicate: str    # Formal detection predicate description
    severity: str               # "CRITICAL" | "WARNING" | "VIOLET_NET" | "INFO"
    highlight_hex: str          # Color hex code
    fix_strategy: str           # Automated remediation description
    tags: List[str] = field(default_factory=list)
    agans_rule: str = ""        # Reference to David J. Agans' 9 Indispensable Rules
    agans_mantra: str = ""      # Exact maxim from Agans book
    agans_summary: str = ""     # Principle rationale from Agans
    google_defense_standard: str = ""  # Google Security & Sanitizer Standard

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "phase": self.phase,
            "category": self.category,
            "detection_predicate": self.detection_predicate,
            "severity": self.severity,
            "highlight_hex": self.highlight_hex,
            "fix_strategy": self.fix_strategy,
            "tags": self.tags,
            "agans_rule": self.agans_rule,
            "agans_mantra": self.agans_mantra,
            "agans_summary": self.agans_summary,
            "google_defense_standard": self.google_defense_standard,
        }


# ─── Phase 1: Software Code Detection Rules (Section 5.2) ────────────────────

CODE_MEM_001 = DetectionRule(
    rule_id="CODE-MEM-001",
    phase="PHASE_1_CODE",
    category="Use-After-Free / Double Free",
    detection_predicate=(
        "CFG path exists where state(ptr) == FREED reaches deref(ptr) or free(ptr)."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Nullify pointer or return early after deallocation.",
    tags=["memory", "safety", "use-after-free", "double-free"],
    agans_rule="Rule 6: Keep an Audit Trail",
    agans_mantra="Write down what you did, in what order, and what happened. Don't trust your memory.",
    agans_summary="Track chronological allocation, free, and dereference events (Ch. 8).",
    google_defense_standard="Google AddressSanitizer (ASan) & GWP-ASan Heap Guard",
)

CODE_MEM_002 = DetectionRule(
    rule_id="CODE-MEM-002",
    phase="PHASE_1_CODE",
    category="Out-of-Bounds Buffer Write",
    detection_predicate=(
        "SMT solver proves index >= buffer.length or index < 0 "
        "is satisfiable along feasible path."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Insert explicit bounds clamp if (idx >= len).",
    tags=["memory", "safety", "buffer-overflow", "bounds-check"],
    agans_rule="Rule 2: Make It Fail",
    agans_mantra="Do it again. Stimulate the failure consistently so you can study it under a microscope.",
    agans_summary="Stimulate boundary-value stress conditions (index >= length) (Ch. 4).",
    google_defense_standard="Google AddressSanitizer (ASan) Buffer Bounds Check",
)

CODE_NUM_003 = DetectionRule(
    rule_id="CODE-NUM-003",
    phase="PHASE_1_CODE",
    category="Unchecked Division by Zero",
    detection_predicate=(
        "Divisor expression d reaches a / d or a % d "
        "without dominating guard d != 0."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Synthesize zero-divisor guard before operation.",
    tags=["arithmetic", "safety", "division-by-zero"],
    agans_rule="Rule 7: Check the Plug",
    agans_mantra="Question your assumptions. Always start with the simple, obvious basics first.",
    agans_summary="Verify fundamental prerequisites: never assume a divisor is non-zero (Ch. 9).",
    google_defense_standard="Google UndefinedBehaviorSanitizer (UBSan) Arithmetic Guard",
)

CODE_SEC_004 = DetectionRule(
    rule_id="CODE-SEC-004",
    phase="PHASE_1_CODE",
    category="Unsanitized Taint Sink",
    detection_predicate=(
        "DFG path connects TaintSource(u) to Sink(v) with SanitizerCount == 0."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Replace raw string concat with parameterized API.",
    tags=["security", "taint", "injection", "xss", "sql-injection"],
    agans_rule="Rule 4: Divide and Conquer",
    agans_mantra="Narrow the search space. Cut the problem in half until the bug has nowhere to hide.",
    agans_summary="Slice data flow systematically from untrusted source to sink (Ch. 6).",
    google_defense_standard="Google SafeSQL & Trusted Types API Contract",
)

CODE_CON_005 = DetectionRule(
    rule_id="CODE-CON-005",
    phase="PHASE_1_CODE",
    category="Data Race / Missing Lock",
    detection_predicate=(
        "Shared mutable variable accessed by >=2 threads "
        "where LockSet(T1) intersection LockSet(T2) == empty."
    ),
    severity="WARNING",
    highlight_hex="#F79009",
    fix_strategy="Wrap critical section in mutex guard or atomic op.",
    tags=["concurrency", "race-condition", "thread-safety"],
    agans_rule="Rule 8: Get a Fresh View",
    agans_mantra="Overcome tunnel vision. Ask for an outside perspective and cross-validate findings.",
    agans_summary="Combine lockset analysis and GNN to spot multi-thread blind spots (Ch. 10).",
    google_defense_standard="Google ThreadSanitizer (TSan) Race Detection",
)

CODE_SEC_006 = DetectionRule(
    rule_id="CODE-SEC-006",
    phase="PHASE_1_CODE",
    category="Command Injection / Insecure Shell Execution",
    detection_predicate=(
        "Call to subprocess or os.system with shell=True or unescaped string formatting "
        "reachable from unvalidated input."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Set shell=False and pass args as sanitized array, or wrap in shlex.quote().",
    tags=["security", "injection", "command-injection", "rce", "shell"],
    agans_rule="Rule 1: Understand the System",
    agans_mantra="Read the manual. Know how the system is supposed to work before deciding it's broken.",
    agans_summary="Understand process argument passing semantics to prevent shell word splitting (Ch. 3).",
    google_defense_standard="Google Project Zero RCE Defense (Safe Subprocess Execution)",
)

CODE_SEC_007 = DetectionRule(
    rule_id="CODE-SEC-007",
    phase="PHASE_1_CODE",
    category="Path Traversal / Arbitrary File Read",
    detection_predicate=(
        "File open/read sink receives path containing unescaped relative traversal tokens (../) "
        "without canonical directory boundary clamp."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Enforce realpath boundary check: os.path.realpath(path).startswith(BASE_DIR).",
    tags=["security", "path-traversal", "filesystem", "boundary-check"],
    agans_rule="Rule 7: Check the Plug",
    agans_mantra="Question your assumptions. Always start with the simple, obvious basics first.",
    agans_summary="Verify fundamental filesystem path boundaries before opening resources (Ch. 9).",
    google_defense_standard="Google BeyondCorp Canonical Path Jail & Realpath Assertion",
)

CODE_SEC_008 = DetectionRule(
    rule_id="CODE-SEC-008",
    phase="PHASE_1_CODE",
    category="Insecure Deserialization / Object Code Execution",
    detection_predicate=(
        "Untrusted byte stream decoded via pickle.loads(), yaml.load() without SafeLoader, "
        "or marshal.loads()."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Replace with safe serialization: json.loads() or yaml.safe_load().",
    tags=["security", "deserialization", "rce", "pickle", "type-safety"],
    agans_rule="Rule 4: Divide and Conquer",
    agans_mantra="Narrow the search space. Cut the problem in half until the bug has nowhere to hide.",
    agans_summary="Isolate data serialization boundaries from dynamic bytecode interpreters (Ch. 6).",
    google_defense_standard="Google Safe Serialization & Protocol Buffers Defense",
)

CODE_SEC_009 = DetectionRule(
    rule_id="CODE-SEC-009",
    phase="PHASE_1_CODE",
    category="Hardcoded Secret / High-Entropy Credential",
    detection_predicate=(
        "High-entropy literal string or private key assigned to security credential variable "
        "(api_key, token, password, private_key)."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Extract secret to environment variable os.environ.get() or vault secret store.",
    tags=["security", "credentials", "secrets", "compliance"],
    agans_rule="Rule 6: Keep an Audit Trail",
    agans_mantra="Write down what you did, in what order, and what happened. Don't trust your memory.",
    agans_summary="Audit all credential access patterns through centralized secrets vaults (Ch. 8).",
    google_defense_standard="Google Secret Manager & Zero-Credentials-in-Code Policy",
)

CODE_SEC_010 = DetectionRule(
    rule_id="CODE-SEC-010",
    phase="PHASE_1_CODE",
    category="Server-Side Request Forgery (SSRF)",
    detection_predicate=(
        "Dynamic or user-controlled network URL dispatched to HTTP client "
        "(requests.get, urllib.urlopen) without IP/domain whitelist verification."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Validate target URL against allowed domain whitelist and block private/loopback IPs.",
    tags=["security", "ssrf", "network", "cloud-metadata"],
    agans_rule="Rule 7: Check the Plug",
    agans_mantra="Question your assumptions. Always start with the simple, obvious basics first.",
    agans_summary="Inspect URL destination boundaries and reject loopback/metadata endpoints (Ch. 9).",
    google_defense_standard="Google Cloud Metadata Defense & SSRF Egress Filtering",
)

CODE_SEC_011 = DetectionRule(
    rule_id="CODE-SEC-011",
    phase="PHASE_1_CODE",
    category="Weak Cryptography / Deprecated Hash",
    detection_predicate=(
        "Cryptographically broken hash function (md5, sha1, des) used for "
        "security token, password hash, or signature calculation."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Upgrade to SHA-256 / SHA-3 or use cryptographically secure argon2 / secrets module.",
    tags=["security", "cryptography", "hashing", "compliance"],
    agans_rule="Rule 1: Understand the System",
    agans_mantra="Read the manual. Know how the system is supposed to work before deciding it's broken.",
    agans_summary="Enforce modern cryptographic hash standards with collision resistance (Ch. 3).",
    google_defense_standard="Google Enterprise Cryptographic Hash & Key Length Standard",
)

CODE_SEC_012 = DetectionRule(
    rule_id="CODE-SEC-012",
    phase="PHASE_1_CODE",
    category="Regular Expression Denial of Service (ReDoS)",
    detection_predicate=(
        "Regular expression contains nested quantifiers ((a+)+, (x*)*y) leading to "
        "exponential polynomial backtracking on non-matching inputs."
    ),
    severity="WARNING",
    highlight_hex="#F79009",
    fix_strategy="Refactor regex pattern to eliminate nested repetition or apply possessive quantifiers.",
    tags=["security", "redos", "regex", "dos", "performance"],
    agans_rule="Rule 4: Divide and Conquer",
    agans_mantra="Narrow the search space. Cut the problem in half until the bug has nowhere to hide.",
    agans_summary="Decompose exponential backtracking state-machine into deterministic finite automata (Ch. 6).",
    google_defense_standard="Google RE2 Linear-Time Regular Expression Standard",
)


# ─── Phase 2: Circuit / Hardware Detection Rules (Section 5.2) ───────────────

CIRC_STA_001 = DetectionRule(
    rule_id="CIRC-STA-001",
    phase="PHASE_2_CIRCUIT",
    category="Setup / Hold Timing Violation",
    detection_predicate=(
        "Static Timing Analysis computes Slack_setup < 0.0 ns "
        "or Slack_hold < 0.0 ns on path."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Insert pipeline register, resize driver, or buffer delay.",
    tags=["timing", "sta", "setup", "hold", "slack"],
    agans_rule="Rule 3: Quit Thinking and Look",
    agans_mantra="Stop guessing and theorizing. Look at the actual signals, bytes, and telemetry.",
    agans_summary="Observe actual waveform delay and prove Slack >= 0.0 ns under Rule 9 (Ch. 5).",
    google_defense_standard="Google Silicon / TPU Static Timing Closure & Clock Gating",
)

CIRC_CDC_002 = DetectionRule(
    rule_id="CIRC-CDC-002",
    phase="PHASE_2_CIRCUIT",
    category="Unsynchronized Clock Crossing",
    detection_predicate=(
        "Arc FF_src(CLK_A) -> FF_dst(CLK_B) where CLK_A != CLK_B "
        "and sync stages < 2."
    ),
    severity="WARNING",
    highlight_hex="#F79009",
    fix_strategy="Instantiate 2-FF synchronizer cell or async Gray FIFO.",
    tags=["cdc", "clock-domain", "metastability", "synchronizer"],
    agans_rule="Rule 1: Understand the System",
    agans_mantra="Read the manual. Know how the system is supposed to work before deciding it's broken.",
    agans_summary="Map asynchronous clock domains and enforce synchronizer contracts (Ch. 3).",
    google_defense_standard="Google Hardware CDC 2-FF & Gray-Code FIFO Synchronizer Standard",
)

CIRC_ERC_003 = DetectionRule(
    rule_id="CIRC-ERC-003",
    phase="PHASE_2_CIRCUIT",
    category="Combinational Feedback Loop",
    detection_predicate=(
        "Cycle v_0 -> v_1 -> ... -> v_0 detected in hypergraph "
        "containing zero sequential elements."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Break combinational loop with clocked D-flip-flop.",
    tags=["erc", "feedback-loop", "combinational", "oscillation"],
    agans_rule="Rule 4: Divide and Conquer",
    agans_mantra="Narrow the search space. Cut the problem in half until the bug has nowhere to hide.",
    agans_summary="Isolate oscillating loop with Tarjan's SCC cycle decomposition (Ch. 6).",
    google_defense_standard="Google ASIC Zero-Combinational-Cycle Rule",
)

CIRC_ERC_004 = DetectionRule(
    rule_id="CIRC-ERC-004",
    phase="PHASE_2_CIRCUIT",
    category="Floating Net / Multi-Driver",
    detection_predicate=(
        "Net driver count |Drivers(e)| == 0 (undriven) or "
        "|Drivers(e)| > 1 without tri-state mux."
    ),
    severity="VIOLET_NET",
    highlight_hex="#7A5AF8",
    fix_strategy="Tie undriven net to default rail or multiplex drivers.",
    tags=["erc", "floating-net", "multi-driver", "x-propagation"],
    agans_rule="Rule 7: Check the Plug",
    agans_mantra="Question your assumptions. Always start with the simple, obvious basics first.",
    agans_summary="Verify power and driver pins are plugged in before timing analysis (Ch. 9).",
    google_defense_standard="Google Hardware ERC Driveability & Bus Contention Isolation",
)

CIRC_PWR_005 = DetectionRule(
    rule_id="CIRC-PWR-005",
    phase="PHASE_2_CIRCUIT",
    category="SPICE IR-Drop / Latch-Up",
    detection_predicate=(
        "Nodal solver finds V_DD - V_node > 0.05 * V_DD or "
        "substrate current exceeds latch-up limit."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Widen M3/M4 power straps and add decoupling caps.",
    tags=["power", "ir-drop", "latch-up", "spice", "analog"],
    agans_rule="Rule 3: Quit Thinking and Look",
    agans_mantra="Stop guessing and theorizing. Look at the actual signals, bytes, and telemetry.",
    agans_summary="Observe ground-truth nodal voltages and metal strap widths (Ch. 5).",
    google_defense_standard="Google TPU Power Grid & Substrate Latch-Up Clamp Standard",
)

CIRC_SEC_006 = DetectionRule(
    rule_id="CIRC-SEC-006",
    phase="PHASE_2_CIRCUIT",
    category="Hardware Trojan / Unauthenticated Test Port",
    detection_predicate=(
        "Scan test chain or JTAG net connects to internal configuration registers "
        "without cryptographic authentication or eFuse lock."
    ),
    severity="CRITICAL",
    highlight_hex="#D92D20",
    fix_strategy="Insert JTAG security lock controller or eFuse challenge-response register.",
    tags=["security", "hardware-trojan", "jtag", "tamper", "supply-chain"],
    agans_rule="Rule 5: Change One Thing at a Time",
    agans_mantra="Isolate the key. Never change more than one variable when diagnosing faults.",
    agans_summary="Isolate test access modes behind an authenticated challenge-response boundary (Ch. 7).",
    google_defense_standard="Google Titan Security Chip & Authenticated JTAG Lockout",
)


# ─── Catalog Index ────────────────────────────────────────────────────────────

ALL_RULES: Dict[str, DetectionRule] = {
    r.rule_id: r for r in [
        CODE_MEM_001, CODE_MEM_002, CODE_NUM_003, CODE_SEC_004, CODE_CON_005,
        CODE_SEC_006, CODE_SEC_007, CODE_SEC_008, CODE_SEC_009,
        CODE_SEC_010, CODE_SEC_011, CODE_SEC_012,
        CIRC_STA_001, CIRC_CDC_002, CIRC_ERC_003, CIRC_ERC_004, CIRC_PWR_005,
        CIRC_SEC_006,
    ]
}

PHASE1_RULES: Dict[str, DetectionRule] = {
    k: v for k, v in ALL_RULES.items() if v.phase == "PHASE_1_CODE"
}

PHASE2_RULES: Dict[str, DetectionRule] = {
    k: v for k, v in ALL_RULES.items() if v.phase == "PHASE_2_CIRCUIT"
}


def get_rule(rule_id: str) -> DetectionRule:
    """Look up a detection rule by its canonical ID."""
    if rule_id not in ALL_RULES:
        raise KeyError(f"Unknown rule ID: {rule_id}")
    return ALL_RULES[rule_id]


def get_rules_by_severity(severity: str) -> List[DetectionRule]:
    """Return all rules matching a severity tier."""
    return [r for r in ALL_RULES.values() if r.severity == severity]


def get_rules_by_tag(tag: str) -> List[DetectionRule]:
    """Return all rules containing a specific tag."""
    return [r for r in ALL_RULES.values() if tag in r.tags]

