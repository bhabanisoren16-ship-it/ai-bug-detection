/**
 * AI Bug Detection & Highlighting System — Client Application v21.0
 * Dual-Phase Automated Defect Localization & Multi-Layer Visual Highlighting
 * Phase 3: AI Code Review · Session History · Real-time Analysis · Keyboard Shortcuts
 */

// ── Global Session State ─────────────────────────────────────────────────────
const SESSION = {
    history: [],         // Array of {id, timestamp, phase, code, language, bugs, summary}
    selectedSnapshotId: null,
    realtimeEnabled: false,
    realtimeTimer: null,
    currentTheme: 'theme-light',
};

document.addEventListener("DOMContentLoaded", () => {
    initThemeToggle();
    initTabs();
    initLineNumbers();
    initSampleButtons();
    initCatalogToggle();
    initAgansToggle();
    initRulesModal();
    loadCatalogRules();
    loadAgansRules();

    // Advanced features
    initKeyboardShortcuts();
    initRealtimeToggle();
    initCharCounter();
    initSeverityFilter();
    initResultSearch();
    initClearEditor();
    initCopyButtons();
    initPhase3();
    initHistory();
    initExportHistory();

    // Default sample load
    loadSampleCode("python");
    loadSampleNetlist();
});

// ── Rules Modal Controller (Accessed Under 📖 Header Icon) ───────────────────
function initRulesModal() {
    const modal = document.getElementById("rules-modal");
    const btnOpen = document.getElementById("btn-header-rules");
    const btnClose = document.getElementById("btn-close-rules-modal");
    const btnFooterClose = document.getElementById("btn-footer-close-rules");
    if (!modal) return;

    function openModal() {
        modal.style.display = "flex";
        document.body.style.overflow = "hidden";
    }

    function closeModal() {
        modal.style.display = "none";
        document.body.style.overflow = "";
    }

    if (btnOpen) btnOpen.addEventListener("click", openModal);
    if (btnClose) btnClose.addEventListener("click", closeModal);
    if (btnFooterClose) btnFooterClose.addEventListener("click", closeModal);

    modal.addEventListener("click", (e) => {
        if (e.target === modal) {
            closeModal();
        }
    });

    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && modal.style.display === "flex") {
            closeModal();
        }
    });

    window.openRulesModal = openModal;
    window.closeRulesModal = closeModal;
}

// ── Card Agans Rule Toggle ───────────────────────────────────────────────────
function toggleCardRule(pillElement) {
    const section = pillElement.closest(".card-agans-section");
    if (!section) return;
    const body = section.querySelector(".card-agans-body");
    if (!body) return;
    const isOpen = section.classList.contains("open");
    if (isOpen) {
        section.classList.remove("open");
        body.style.display = "none";
    } else {
        section.classList.add("open");
        body.style.display = "flex";
    }
}
window.toggleCardRule = toggleCardRule;

// ── Theme Toggle (Moon/Sun icon button) ─────────────────────────────────────
function initThemeToggle() {
    const btn = document.getElementById("btn-toggle-theme");
    const icon = document.getElementById("theme-icon");

    // Restore from localStorage
    const saved = localStorage.getItem("bug_detector_theme") || "theme-light";
    SESSION.currentTheme = saved;
    applyTheme(saved);
    if (icon) icon.textContent = saved === "theme-cyberpunk" ? "☀️" : "🌙";

    if (btn) {
        btn.addEventListener("click", () => {
            const newTheme = SESSION.currentTheme === "theme-light" ? "theme-cyberpunk" : "theme-light";
            SESSION.currentTheme = newTheme;
            applyTheme(newTheme);
            localStorage.setItem("bug_detector_theme", newTheme);
            if (icon) icon.textContent = newTheme === "theme-cyberpunk" ? "☀️" : "🌙";
            showToast(newTheme === "theme-cyberpunk" ? "🌃 Cyberpunk theme activated" : "☀️ Light theme activated", "info");
        });
    }
}

// Legacy compatibility
function initThemeSelector() { initThemeToggle(); }

function applyTheme(themeName) {
    document.body.classList.remove("theme-cyberpunk", "theme-light");
    if (themeName && themeName === "theme-cyberpunk") {
        document.body.classList.add("theme-cyberpunk");
    } else {
        document.body.classList.add("theme-light");
    }
}

// ── Tab Management ──────────────────────────────────────────────────────────
function initTabs() {
    const tabs = document.querySelectorAll(".tab-btn");
    tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            tabs.forEach(t => t.classList.remove("active"));
            document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));

            tab.classList.add("active");
            const targetId = tab.getAttribute("data-tab");
            const targetPanel = document.getElementById(targetId);
            if (targetPanel) {
                targetPanel.classList.add("active");
                if (targetId === "tab-phase2") {
                    const resBox = document.getElementById("circuit-results");
                    if (resBox && resBox.querySelector(".empty-state")) {
                        runCircuitAnalysis();
                    }
                }
            }
        });
    });
}

// ── Line Number Sync & Caret Handling ────────────────────────────────────────
function initLineNumbers() {
    const codeEditor = document.getElementById("code-editor");
    const codeGutter = document.getElementById("code-gutter");

    const netlistEditor = document.getElementById("netlist-editor");
    const netlistGutter = document.getElementById("netlist-gutter");

    function updateGutter(editor, gutter) {
        if (!editor || !gutter) return;
        const lines = editor.value.split("\n").length;
        let numbers = "";
        for (let i = 1; i <= lines; i++) {
            numbers += i + "\n";
        }
        gutter.textContent = numbers;

        // Auto-widen gutter if lines >= 1000
        if (lines >= 1000) {
            gutter.style.width = "64px";
            gutter.style.minWidth = "64px";
        } else {
            gutter.style.width = "48px";
            gutter.style.minWidth = "48px";
        }
    }

    function setupEditor(editor, gutter) {
        if (!editor) return;

        // Clicking wrapper outside editor transfers focus directly to editor
        const wrapper = editor.closest(".editor-wrapper");
        if (wrapper) {
            wrapper.addEventListener("click", (e) => {
                if (e.target === wrapper) {
                    editor.focus();
                }
            });
        }

        // Clicking gutter line number navigates cursor directly to that line
        if (gutter) {
            gutter.addEventListener("click", (e) => {
                const rect = gutter.getBoundingClientRect();
                const offsetY = e.clientY - rect.top + editor.scrollTop;
                const padding = 14;
                const lineHeight = 22;
                const targetLine = Math.max(1, Math.floor((offsetY - padding) / lineHeight) + 1);
                jumpToEditorLine(editor.id, targetLine, 1);
            });
        }

        // Smart keyboard caret handling: Tab (indent), Shift+Tab (outdent), Enter (auto-indent)
        editor.addEventListener("keydown", function(e) {
            if (e.key === "Tab") {
                e.preventDefault();
                const start = this.selectionStart;
                const end = this.selectionEnd;
                const value = this.value;

                if (e.shiftKey) {
                    // Shift+Tab: Outdent by up to 4 spaces
                    const lineStart = value.lastIndexOf("\n", start - 1) + 1;
                    const lineEnd = value.indexOf("\n", end);
                    const actualLineEnd = lineEnd === -1 ? value.length : lineEnd;
                    const lines = value.substring(lineStart, actualLineEnd).split("\n");
                    let removedChars = 0;
                    let firstLineRemoved = 0;

                    const newLines = lines.map((line, idx) => {
                        const match = line.match(/^ {1,4}/);
                        if (match) {
                            const len = match[0].length;
                            removedChars += len;
                            if (idx === 0) firstLineRemoved = len;
                            return line.substring(len);
                        }
                        return line;
                    });

                    this.value = value.substring(0, lineStart) + newLines.join("\n") + value.substring(actualLineEnd);
                    this.selectionStart = Math.max(lineStart, start - firstLineRemoved);
                    this.selectionEnd = Math.max(lineStart, end - removedChars);
                } else {
                    if (start === end) {
                        // Single cursor: Insert 4 spaces using execCommand (preserves native undo/redo stack)
                        if (!document.execCommand("insertText", false, "    ")) {
                            this.setRangeText("    ", start, end, "end");
                        }
                    } else {
                        // Range selection: Indent all selected lines by 4 spaces
                        const lineStart = value.lastIndexOf("\n", start - 1) + 1;
                        const lineEnd = value.indexOf("\n", end);
                        const actualLineEnd = lineEnd === -1 ? value.length : lineEnd;
                        const lines = value.substring(lineStart, actualLineEnd).split("\n");
                        const newLines = lines.map(line => "    " + line);
                        const addedTotal = newLines.length * 4;

                        this.value = value.substring(0, lineStart) + newLines.join("\n") + value.substring(actualLineEnd);
                        this.selectionStart = start + 4;
                        this.selectionEnd = end + addedTotal;
                    }
                }

                if (gutter) updateGutter(editor, gutter);
                syncScroll();
                return;
            }

            // Enter key: Preserve leading whitespace/indentation of previous line
            if (e.key === "Enter") {
                const start = this.selectionStart;
                const value = this.value;
                const lineStart = value.lastIndexOf("\n", start - 1) + 1;
                const currentLine = value.substring(lineStart, start);
                const indentMatch = currentLine.match(/^[ \t]+/);
                if (indentMatch) {
                    e.preventDefault();
                    const indent = indentMatch[0];
                    const extra = currentLine.trimEnd().endsWith(":") || currentLine.trimEnd().endsWith("{") ? "    " : "";
                    const insert = "\n" + indent + extra;
                    if (!document.execCommand("insertText", false, insert)) {
                        this.setRangeText(insert, start, start, "end");
                    }
                    if (gutter) updateGutter(editor, gutter);
                    syncScroll();
                    return;
                }
            }
        });

        // Synchronize scroll on input, scroll, keyup (arrow key navigation), and click
        const syncScroll = () => {
            if (gutter) gutter.scrollTop = editor.scrollTop;
        };

        editor.addEventListener("scroll", syncScroll, { passive: true });
        editor.addEventListener("keyup", syncScroll);
        editor.addEventListener("click", syncScroll);
        editor.addEventListener("input", () => {
            if (gutter) updateGutter(editor, gutter);
            syncScroll();
        });

        if (gutter) updateGutter(editor, gutter);
    }

    setupEditor(codeEditor, codeGutter);
    setupEditor(netlistEditor, netlistGutter);
}

// Jump editor caret focus to specific line/col
function jumpToEditorLine(editorId, lineNum, colNum = 1) {
    const editor = document.getElementById(editorId);
    if (!editor) return;
    const lines = editor.value.split("\n");
    let targetIndex = 0;
    const targetLine = Math.min(Math.max(1, lineNum), lines.length);
    for (let i = 0; i < targetLine - 1; i++) {
        targetIndex += lines[i].length + 1;
    }
    const lineLength = (lines[targetLine - 1] || "").length;
    const colIndex = Math.min(Math.max(0, colNum - 1), lineLength);
    const finalPos = targetIndex + colIndex;

    editor.focus();
    editor.setSelectionRange(finalPos, targetIndex + lineLength);

    const approxLineHeight = 22;
    editor.scrollTop = Math.max(0, (targetLine - 3) * approxLineHeight);
    const gutterId = editorId === "code-editor" ? "code-gutter" : "netlist-gutter";
    const gutter = document.getElementById(gutterId);
    if (gutter) gutter.scrollTop = editor.scrollTop;
}
window.jumpToEditorLine = jumpToEditorLine;

// ── Sample Code & Netlists ──────────────────────────────────────────────────
const SAMPLES = {
    python: `import os

def process_packet(data):
    # Allocate packet buffer
    buf = allocate_buffer(1024)
    
    # Unsanitized user input -> SQL Query (Taint Vulnerability)
    user_input = input("Enter filter parameter: ")
    query = "SELECT * FROM packets WHERE filter = '" + user_input + "'"
    
    length = len(data)
    divisor = 0
    # Unchecked division by zero
    ratio = length / divisor
    
    if length > 1500:
        free_buf(buf)
    
    # Use-After-Free: buffer passed after conditional deallocation
    process(buf)
    
    # Off-by-one array index boundary overflow
    results = []
    for i in range(length):
        if data[i] == data[i + 1]:
            results.append(i)
            
    return results

def append_item(val, target_list=[]):
    """Mutable default argument bug."""
    target_list.append(val)
    return target_list

def check_status(val):
    # Identity check with None bug
    if val == None:
        return "Not set"
    return "Valid"

def worker_thread(shared_counter):
    # Data race on shared variable without mutex lock
    shared_counter += 1
`,
    c: `#include <stdio.h>
#include <stdlib.h>

void handle_connection(int sock) {
    char *session = (char *)malloc(256);
    int count = 0;
    
    // Division by zero
    int rate = 100 / count;
    
    if (sock < 0) {
        free(session);
    }
    
    // Use-After-Free: session dereferenced after free
    session[0] = 'A';
    
    // Buffer overflow: off-by-one boundary
    int arr[10];
    for (int i = 0; i <= 10; i++) {
        arr[i] = i * 2;
    }
}
`
};

const SAMPLE_NETLIST_ALU = {
    "module": "core_alu_pipeline",
    "gates": {
        "FF_Launch": {"id": "FF_Launch", "type": "DFF", "clock_domain": "CLK_A", "delay_ns": 0.0, "clk_to_q_ns": 0.18, "setup_ns": 0.12, "hold_ns": 0.05},
        "AND2_U1": {"id": "AND2_U1", "type": "AND", "clock_domain": "CLK_A", "delay_ns": 0.35},
        "LUT6_U2": {"id": "LUT6_U2", "type": "LUT", "clock_domain": "CLK_A", "delay_ns": 0.62},
        "CARRY8_U4": {"id": "CARRY8_U4", "type": "CARRY", "clock_domain": "CLK_A", "delay_ns": 0.85},
        "LUT6_MUX": {"id": "LUT6_MUX", "type": "MUX", "clock_domain": "CLK_A", "delay_ns": 0.42},
        "FF_Capture": {"id": "FF_Capture", "type": "DFF", "clock_domain": "CLK_B", "delay_ns": 0.0, "clk_to_q_ns": 0.18, "setup_ns": 0.12, "hold_ns": 0.05}
    },
    "nets": [
        {"name": "alu_input_data", "drivers": ["FF_Launch"], "sinks": ["AND2_U1"], "bbox": ["M1", 20.0, 40.0, 60.0, 48.0]},
        {"name": "data_bus_n0", "drivers": ["AND2_U1"], "sinks": ["LUT6_U2"], "bbox": ["M2", 60.0, 40.0, 110.0, 52.0]},
        {"name": "carry_chain_n3", "drivers": ["LUT6_U2"], "sinks": ["CARRY8_U4"], "bbox": ["M2", 110.0, 45.0, 160.0, 60.0]},
        {"name": "alu_carry_n7", "drivers": ["CARRY8_U4"], "sinks": ["LUT6_MUX"], "bbox": ["M3", 160.0, 50.0, 210.0, 75.0]},
        {"name": "capture_din", "drivers": ["LUT6_MUX"], "sinks": ["FF_Capture"], "bbox": ["M3", 210.0, 60.0, 260.0, 80.0]}
    ],
    "timing_paths": [
        {
            "launch_ff": "FF_Launch",
            "capture_ff": "FF_Capture",
            "launch_clock": "CLK_A",
            "capture_clock": "CLK_B",
            "comb_cone": ["AND2_U1", "LUT6_U2", "CARRY8_U4", "LUT6_MUX"],
            "clk_period_ns": 2.0,
            "slack": -0.420,
            "slack_ns": -0.420,
            "delay_ns": 2.420,
            "required_ns": 2.000,
            "synced": false,
            "uncertainty_ns": 0.05,
            "crossing_net": "alu_carry_n7",
            "vcd_window_ps": [18420, 18980],
            "bbox": ["M3", 142.4, 88.0, 219.6, 104.2]
        }
    ]
};

const SAMPLE_NETLIST_LOOP = {
    "module": "seq_fsm_control",
    "gates": {
        "DFF_State0": {"id": "DFF_State0", "type": "DFF", "clock_domain": "CLK_CORE", "delay_ns": 0.0},
        "G_NAND_A": {"id": "G_NAND_A", "type": "NAND2", "clock_domain": "CLK_CORE", "delay_ns": 0.18},
        "G_INV_B": {"id": "G_INV_B", "type": "INV", "clock_domain": "CLK_CORE", "delay_ns": 0.12},
        "G_NOR_FEEDBACK": {"id": "G_NOR_FEEDBACK", "type": "NOR2", "clock_domain": "CLK_CORE", "delay_ns": 0.20}
    },
    "nets": [
        {"name": "net_state_fsm", "drivers": ["DFF_State0"], "sinks": ["G_NAND_A"], "bbox": ["M1", 30.0, 50.0, 70.0, 56.0]},
        {"name": "net_loop_fwd", "drivers": ["G_NAND_A"], "sinks": ["G_INV_B"], "bbox": ["M2", 70.0, 50.0, 120.0, 58.0]},
        {"name": "net_loop_mid", "drivers": ["G_INV_B"], "sinks": ["G_NOR_FEEDBACK"], "bbox": ["M2", 120.0, 52.0, 170.0, 62.0]},
        {"name": "net_feedback_err", "drivers": ["G_NOR_FEEDBACK"], "sinks": ["G_NAND_A"], "bbox": ["M3", 170.0, 48.0, 70.0, 48.0]},
        {"name": "net_unconnected_float", "drivers": [], "sinks": ["G_NOR_FEEDBACK"], "bbox": ["M1", 10.0, 10.0, 40.0, 20.0]}
    ]
};

const SAMPLE_NETLIST_SPICE = {
    "module": "soc_power_security_mgmt",
    "gates": {
        "CORE_REG_ARRAY": {"id": "CORE_REG_ARRAY", "type": "DFF", "clock_domain": "CLK_SYS", "delay_ns": 0.0},
        "SEC_CTRL_UNIT": {"id": "SEC_CTRL_UNIT", "type": "FSM", "clock_domain": "CLK_SYS", "delay_ns": 0.25}
    },
    "nets": [
        {"name": "jtag_tck_scan_en", "drivers": ["PAD_TEST_TCK"], "sinks": ["CORE_REG_ARRAY", "SEC_CTRL_UNIT"], "bbox": ["M1", 10.0, 120.0, 80.0, 126.0]},
        {"name": "sys_reset_n", "drivers": ["PAD_RESET"], "sinks": ["CORE_REG_ARRAY"], "bbox": ["M1", 10.0, 60.0, 50.0, 65.0]}
    ],
    "power_nodes": [
        {
            "node_id": "VDD_M3_CORE_RAIL_0",
            "name": "VDD_M3_CORE_RAIL_0",
            "v_nominal": 1.0,
            "v_actual": 0.918,
            "i_load_ma": 42.5,
            "r_metal_ohms": 7.4,
            "metal_layer": "M3",
            "bbox": [140.0, 80.0, 220.0, 110.0]
        }
    ]
};

const SAMPLE_NETLIST = SAMPLE_NETLIST_ALU;

function loadSampleCode(type) {
    const editor = document.getElementById("code-editor");
    const gutter = document.getElementById("code-gutter");
    if (!editor) return;

    editor.value = SAMPLES[type] || SAMPLES.python;
    if (gutter) {
        const lines = editor.value.split("\n").length;
        let numbers = "";
        for (let i = 1; i <= lines; i++) numbers += i + "\n";
        gutter.textContent = numbers;
    }

    const btnPy = document.getElementById("btn-sample-py");
    const btnC = document.getElementById("btn-sample-c");
    if (btnPy) btnPy.classList.toggle("active-sample", type === "python");
    if (btnC) btnC.classList.toggle("active-sample", type === "c");

    runCodeAnalysis();
}

function loadSampleNetlist(netlistObj, sampleKey = "alu") {
    const editor = document.getElementById("netlist-editor");
    const gutter = document.getElementById("netlist-gutter");
    if (!editor) return;

    const data = netlistObj || SAMPLE_NETLIST_ALU;
    editor.value = JSON.stringify(data, null, 2);
    if (gutter) {
        const lines = editor.value.split("\n").length;
        let numbers = "";
        for (let i = 1; i <= lines; i++) numbers += i + "\n";
        gutter.textContent = numbers;
    }

    const btnAlu = document.getElementById("btn-sample-alu");
    const btnLoop = document.getElementById("btn-sample-loop");
    const btnSpice = document.getElementById("btn-sample-spice");
    if (btnAlu) btnAlu.classList.toggle("active-sample", sampleKey === "alu");
    if (btnLoop) btnLoop.classList.toggle("active-sample", sampleKey === "loop");
    if (btnSpice) btnSpice.classList.toggle("active-sample", sampleKey === "spice");

    // Automatically trigger circuit analysis for instant live feedback!
    runCircuitAnalysis();
}

function initSampleButtons() {
    const btnPython = document.getElementById("btn-sample-py");
    const btnC = document.getElementById("btn-sample-c");
    const btnNetlist = document.getElementById("btn-sample-netlist");

    const btnSampleAlu = document.getElementById("btn-sample-alu");
    const btnSampleLoop = document.getElementById("btn-sample-loop");
    const btnSampleSpice = document.getElementById("btn-sample-spice");

    if (btnPython) btnPython.addEventListener("click", () => loadSampleCode("python"));
    if (btnC) btnC.addEventListener("click", () => loadSampleCode("c"));
    if (btnNetlist) btnNetlist.addEventListener("click", () => loadSampleNetlist(SAMPLE_NETLIST_ALU, "alu"));

    if (btnSampleAlu) btnSampleAlu.addEventListener("click", () => loadSampleNetlist(SAMPLE_NETLIST_ALU, "alu"));
    if (btnSampleLoop) btnSampleLoop.addEventListener("click", () => loadSampleNetlist(SAMPLE_NETLIST_LOOP, "loop"));
    if (btnSampleSpice) btnSampleSpice.addEventListener("click", () => loadSampleNetlist(SAMPLE_NETLIST_SPICE, "spice"));

    const btnAnalyzeCode = document.getElementById("btn-analyze-code");
    if (btnAnalyzeCode) btnAnalyzeCode.addEventListener("click", runCodeAnalysis);

    const btnAnalyzeCircuit = document.getElementById("btn-analyze-circuit");
    if (btnAnalyzeCircuit) btnAnalyzeCircuit.addEventListener("click", runCircuitAnalysis);

    const btnExportSarif = document.getElementById("btn-export-sarif");
    if (btnExportSarif) btnExportSarif.addEventListener("click", exportSarif);

    const btnAutofix = document.getElementById("btn-autofix-all");
    if (btnAutofix) btnAutofix.addEventListener("click", runAutofixAll);

    const btnAutofixCircuit = document.getElementById("btn-autofix-circuit");
    if (btnAutofixCircuit) btnAutofixCircuit.addEventListener("click", autofixAllCircuit);
}

// ── API: Phase 1 Code Analysis ──────────────────────────────────────────────
async function runCodeAnalysis() {
    const editor = document.getElementById("code-editor");
    const btn = document.getElementById("btn-analyze-code");
    const resultsContainer = document.getElementById("code-results");

    if (!editor || !btn) return;
    const sourceCode = editor.value;

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Detecting Bugs...';
    resultsContainer.innerHTML = `
        <div class="empty-state">
            <div class="empty-icon"><span class="spinner"></span></div>
            <p><strong>Running Dual-Phase Detection Engine...</strong><br>Parsing AST, analyzing memory lifecycles, and evaluating taint paths.</p>
        </div>
    `;

    try {
        const langSel = document.getElementById("language-selector");
        const language = (langSel && langSel.value !== "auto") ? langSel.value : (sourceCode.includes("#include") ? "c" : "python");

        const payload = {
            source_code: sourceCode,
            filename: `source.${language === "c" ? "c" : (language === "javascript" ? "js" : "py")}`,
            language
        };

        const res = await fetch("/api/analyze/code", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });

        if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
        const data = await res.json();
        renderCodeResults(data, sourceCode);

        // Save to session history
        const highlights = data.highlights || [];
        if (window.saveToHistory) window.saveToHistory("phase1", sourceCode, language, highlights, `${highlights.length} bug(s) detected`);
        if (highlights.length > 0) showToast(`⚡ ${highlights.length} bug(s) detected`, highlights.some(h => (h.severity||"").toUpperCase() === "CRITICAL") ? "error" : "warn");
        else showToast("✅ No bugs detected — code is clean!", "success");
    } catch (err) {
        resultsContainer.innerHTML = `
            <div class="empty-state" style="border-color: var(--color-critical);">
                <div class="empty-icon">⚠️</div>
                <p><strong>Analysis Error:</strong><br>${escapeHtml(err.message)}</p>
            </div>
        `;
        showToast("Analysis failed: " + err.message, "error");
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>⚡</span> Run Bug Detection <kbd class="btn-kbd">Ctrl+↵</kbd>';
    }
}

// ── Render Phase 1 Code Results ─────────────────────────────────────────────
function renderCodeResults(data, sourceCode) {
    const resultsContainer = document.getElementById("code-results");
    const countTotal = document.getElementById("stat-code-total");
    const countCrit = document.getElementById("stat-code-crit");
    const countWarn = document.getElementById("stat-code-warn");
    const statStatus = document.getElementById("stat-code-status");

    const highlights = data.highlights || [];
    let crit = 0, warn = 0;

    highlights.forEach(h => {
        const sev = (h.severity || "").toUpperCase();
        if (sev === "CRITICAL" || sev === "ERROR") crit++;
        else warn++;
    });

    if (countTotal) animateStatValue(countTotal, highlights.length);
    if (countCrit) animateStatValue(countCrit, crit);
    if (countWarn) animateStatValue(countWarn, warn);
    if (statStatus) {
        statStatus.textContent = crit > 0 ? "ACTION REQ" : (highlights.length > 0 ? "REVIEW" : "CLEAN");
        statStatus.style.color = crit > 0 ? "#dc2626" : (highlights.length > 0 ? "#d97706" : "#16a34a");
    }

    // Update Defence Shield Badge
    const secDefense = data.security_defense_posture || (data.pragmatic_analysis ? data.pragmatic_analysis.security_defense : null);
    const shieldBadge = document.getElementById("defense-shield-badge");
    if (shieldBadge && secDefense) {
        shieldBadge.innerHTML = `<span>🛡️</span> Defence: ${escapeHtml(secDefense.defensive_grade)} (${secDefense.defensive_score}/100)`;
        shieldBadge.title = `Defensive Posture: ${secDefense.shield_status} · Guards: ${secDefense.defensive_guards_detected}`;
    }

    if (highlights.length === 0) {
        resultsContainer.innerHTML = `
            <div class="empty-state">
                <div class="empty-icon">✅</div>
                <p><strong>Zero Bugs Detected!</strong><br>Codebase passes all AST, taint, and memory safety checks cleanly.</p>
            </div>
        `;
        return;
    }

    const lines = sourceCode.split("\n");
    let html = "";

    highlights.forEach((h, idx) => {
        const lineNum = h.line || (h.code_span ? h.code_span.start_line : 1);
        const colNum = h.column || (h.code_span ? h.code_span.start_col : 1);
        const codeLine = lines[lineNum - 1] || "";
        const sevClass = (h.severity || "warning").toLowerCase();

        // Agans Rule Info
        const agansBadge = h.agans_badge || h.agans_rule || "Rule 3: Quit Thinking and Look";
        const agansMantra = h.agans_mantra || (h.agans_protocol && h.agans_protocol.primary_info ? h.agans_protocol.primary_info.mantra : "");
        const agansGuidance = h.agans_rationale || h.agans_summary || (h.agans_protocol ? h.agans_protocol.rationale : "");
        const agansChapter = h.agans_chapter || (h.agans_protocol && h.agans_protocol.primary_info ? h.agans_protocol.primary_info.chapter_number : "");

        const agansBannerHtml = agansBadge ? `
            <div class="card-agans-section">
                <div class="card-agans-pill" onclick="toggleCardRule(this)" title="Click to view Agans Book Reference">
                    <span class="pill-icon">📖</span>
                    <span class="pill-title"><strong>${escapeHtml(agansBadge)}</strong> <span class="pill-chapter">${agansChapter ? `Ch. ${agansChapter}` : "Book Ref"}</span></span>
                    <span class="pill-toggle-arrow">▾</span>
                </div>
                <div class="card-agans-body" style="display: none;">
                    ${agansMantra ? `<div class="agans-mantra-text">"${escapeHtml(agansMantra)}"</div>` : ""}
                    ${agansGuidance ? `<div class="agans-guidance-text">💡 <strong>Agans Advice:</strong> ${escapeHtml(agansGuidance)}</div>` : ""}
                </div>
            </div>
        ` : "";

        // Causal trail HTML (Agans Rule 6: Keep an Audit Trail)
        let causalHtml = "";
        const trace = h.causal_trail || h.causal_trace || [];
        if (trace.length > 0) {
            causalHtml = `
                <div class="causal-trail">
                    <div style="font-size: 11px; font-weight: 700; color: #475569; margin-bottom: 4px;">
                        <span>📋</span> Audit Trail (Agans Rule 6: Keep an Audit Trail):
                    </div>
                    ${trace.map(c => `<span class="causal-step">Step ${c.step || c.step_index}: ${escapeHtml(c.desc || c.label)}</span>`).join(" ➔ ")}
                </div>
            `;
        }

        // Patch Diff Box (Agans Rule 5: Change One Thing at a Time)
        let patchHtml = "";
        const diffText = h.patch_diff || (h.auto_remediation ? h.auto_remediation.unified_diff : "");
        if (diffText) {
            const diffLines = diffText.split("\n").map(l => {
                if (l.startsWith("+")) return `<div class="diff-add">${escapeHtml(l)}</div>`;
                if (l.startsWith("-")) return `<div class="diff-del">${escapeHtml(l)}</div>`;
                return `<div>${escapeHtml(l)}</div>`;
            }).join("");

            patchHtml = `
                <div class="diff-box">
                    <div class="diff-header">
                        <div style="display: flex; align-items: center; gap: 8px;">
                            <span>🛠️</span>
                            <strong>Automated Remediation</strong>
                            <span class="badge" style="background: #e0f2fe; color: #0284c7; border: 1px solid #7dd3fc; font-size: 10px; padding: 2px 7px;">
                                Rule 5: Change One Thing
                            </span>
                        </div>
                        <button class="btn btn-secondary btn-sm btn-verify-fix"
                                data-diagnostic-id="${h.diagnostic_id || idx}"
                                data-rule-id="${h.rule_id}"
                                data-patch="${encodeURIComponent(diffText)}">
                            <span>⚡</span> Apply Fix &amp; Verify (Rule 9)
                        </button>
                    </div>
                    <div class="diff-body">${diffLines}</div>
                    <div id="verify-status-${h.diagnostic_id || idx}"></div>
                </div>
            `;
        }

        const isSecurity = (h.rule_id || "").includes("SEC") || (h.category || "").toLowerCase().includes("security") || (h.message || "").toLowerCase().includes("injection") || (h.message || "").toLowerCase().includes("traversal") || (h.message || "").toLowerCase().includes("credential") || (h.message || "").toLowerCase().includes("deserialization");
        const secBadgeHtml = isSecurity ? `<span class="badge badge-security">🛡️ Security Alert</span>` : "";

        html += `
            <div class="diag-card ${sevClass}" id="diag-card-${h.diagnostic_id || idx}" data-severity="${escapeHtml(h.severity || 'INFO')}">
                <div class="diag-header">
                    <div class="diag-title">
                        <span class="badge ${sevClass}">${escapeHtml(h.severity)}</span>
                        <strong>${escapeHtml(h.category || "Bug")}</strong>
                        <span style="font-family: monospace; font-size: 11px; color: var(--text-dim);">${escapeHtml(h.rule_id)}</span>
                        ${secBadgeHtml}
                    </div>
                    <span class="diag-location" onclick="jumpToEditorLine('code-editor', ${lineNum}, ${colNum})" title="Click to jump cursor to line ${lineNum}">Line ${lineNum}:${colNum}</span>
                </div>

                <div class="diag-message">${escapeHtml(h.message)}</div>
                ${agansBannerHtml}
                ${causalHtml}

                <div class="code-overlay-block" onclick="jumpToEditorLine('code-editor', ${lineNum}, ${colNum})" title="Click to jump cursor to line ${lineNum}">
                    <span class="line-badge">Line ${lineNum}</span>
                    <code>${escapeHtml(codeLine.trim())}</code>
                </div>

                ${patchHtml}
            </div>
        `;
    });

    resultsContainer.innerHTML = html;

    // Attach patch fix handlers
    document.querySelectorAll(".btn-verify-fix").forEach(btn => {
        btn.addEventListener("click", () => verifyFix(btn));
    });
}

// ── API: Phase 2 Circuit Analysis ───────────────────────────────────────────
async function runCircuitAnalysis() {
    const editor = document.getElementById("netlist-editor");
    const btn = document.getElementById("btn-analyze-circuit");
    const resultsContainer = document.getElementById("circuit-results");

    if (!editor || !btn) return;

    let netlist;
    try {
        netlist = JSON.parse(editor.value);
    } catch (e) {
        alert("Invalid JSON format in Netlist Editor: " + e.message);
        return;
    }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Verifying Circuit...';
    resultsContainer.innerHTML = `
        <div class="empty-state">
            <div class="empty-icon"><span class="spinner"></span></div>
            <p><strong>Running Phase 2 Engine...</strong><br>Checking static timing slack, CDC metastability, and floating pins.</p>
        </div>
    `;

    try {
        const res = await fetch("/api/analyze/circuit", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ netlist: netlist })
        });

        if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
        const data = await res.json();
        renderCircuitResults(data);
        // Wire history + toast after circuit analysis
        const hl = data.highlights || [];
        if (window.afterCircuitAnalysis) window.afterCircuitAnalysis(hl, netlist);
        if (hl.length > 0 && window.showToast) window.showToast(`⚡ ${hl.length} circuit violation(s) found`, "warn");
        else if (window.showToast) window.showToast("✅ Circuit design is clean!", "success");
    } catch (err) {
        resultsContainer.innerHTML = `
            <div class="empty-state" style="border-color: var(--color-critical);">
                <div class="empty-icon">⚠️</div>
                <p><strong>Circuit Verification Error:</strong><br>${escapeHtml(err.message)}</p>
            </div>
        `;
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>⚡</span> Verify Circuit Netlist';
    }
}

// ── Phase 2: Visual 4-View Cross-Probe SVG Generators (Figure 2) ────────────
function generateSchematicSVG(h, idx) {
    const isSta = h.rule_id === "CIRC-STA-001" || h.rule_id === "CIRC-CDC-002";
    const isLoop = h.rule_id === "CIRC-ERC-003";
    const isPwr = h.rule_id === "CIRC-PWR-005";
    const isFloat = h.rule_id === "CIRC-ERC-004";

    if (isSta) {
        return `
        <svg class="circuit-svg-canvas" viewBox="0 0 620 120" xmlns="http://www.w3.org/2000/svg">
            <rect width="620" height="120" fill="none"/>
            <line x1="330" y1="10" x2="330" y2="110" stroke="#f59e0b" stroke-dasharray="4 4" stroke-width="2"/>
            <text x="335" y="22" font-size="9" fill="#d97706" font-family="monospace" font-weight="700">Domain Crossing: CLK_A ➔ CLK_B</text>

            <rect x="20" y="35" width="60" height="50" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="2"/>
            <text x="50" y="55" font-size="10" fill="#1e3a8a" font-weight="700" text-anchor="middle" font-family="monospace">DFF_Lnch</text>
            <text x="50" y="72" font-size="8.5" fill="#3b82f6" text-anchor="middle" font-family="monospace">CLK_A</text>

            <path d="M 95 60 L 140 30 L 310 30 L 310 90 L 140 90 Z" fill="rgba(239, 68, 68, 0.12)" stroke="#ef4444" stroke-width="1.5" stroke-dasharray="3 3"/>
            <text x="210" y="24" font-size="9" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">⚠️ FAILING LOGIC CONE (Slack: -0.420ns)</text>

            <rect x="110" y="45" width="45" height="30" rx="3" fill="#ffffff" stroke="#ef4444" stroke-width="1.5"/>
            <text x="132" y="64" font-size="9" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">AND2</text>

            <rect x="180" y="45" width="45" height="30" rx="3" fill="#ffffff" stroke="#ef4444" stroke-width="1.5"/>
            <text x="202" y="64" font-size="9" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">LUT6</text>

            <polygon points="250,40 285,48 285,72 250,80" fill="#ffffff" stroke="#ef4444" stroke-width="1.5"/>
            <text x="268" y="64" font-size="9" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">MUX</text>

            <line x1="80" y1="60" x2="110" y2="60" stroke="#2563eb" stroke-width="2"/>
            <line x1="155" y1="60" x2="180" y2="60" stroke="#ef4444" stroke-width="2"/>
            <line x1="225" y1="60" x2="250" y2="60" stroke="#ef4444" stroke-width="2"/>
            <line x1="285" y1="60" x2="380" y2="60" stroke="#ef4444" stroke-width="2"/>

            <rect x="380" y="35" width="60" height="50" rx="4" fill="#fef2f2" stroke="#dc2626" stroke-width="2"/>
            <text x="410" y="55" font-size="10" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">DFF_Capt</text>
            <text x="410" y="72" font-size="8.5" fill="#dc2626" text-anchor="middle" font-family="monospace">CLK_B (Meta)</text>

            <rect x="460" y="42" width="145" height="36" rx="4" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>
            <text x="532" y="56" font-size="8.5" fill="#15803d" font-weight="700" text-anchor="middle" font-family="monospace">Agans Rule 9 ECO:</text>
            <text x="532" y="69" font-size="8" fill="#166534" text-anchor="middle" font-family="monospace">+ 2-FF Sync &amp; Reg Balance</text>
        </svg>`;
    } else if (isLoop) {
        return `
        <svg class="circuit-svg-canvas" viewBox="0 0 620 120" xmlns="http://www.w3.org/2000/svg">
            <rect width="620" height="120" fill="none"/>
            <text x="310" y="20" font-size="9.5" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">⚠️ UNCLOCKED COMBINATIONAL FEEDBACK LOOP (CIRC-ERC-003)</text>
            <rect x="80" y="40" width="65" height="35" rx="4" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
            <text x="112" y="62" font-size="10" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">NAND2_A</text>
            <rect x="230" y="40" width="65" height="35" rx="4" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
            <text x="262" y="62" font-size="10" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">INV_B</text>
            <rect x="380" y="40" width="65" height="35" rx="4" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
            <text x="412" y="62" font-size="10" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">NOR2_FB</text>
            <line x1="145" y1="57" x2="230" y2="57" stroke="#dc2626" stroke-width="2"/>
            <line x1="295" y1="57" x2="380" y2="57" stroke="#dc2626" stroke-width="2"/>
            <path d="M 445 57 L 475 57 L 475 98 L 60 98 L 60 57 L 80 57" fill="none" stroke="#dc2626" stroke-width="2.2" stroke-dasharray="5 3"/>
            <text x="260" y="94" font-size="8.5" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">↺ Cyclic Combinational Adjacency (Zero Clock Latches)</text>
            <rect x="490" y="38" width="115" height="40" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.5"/>
            <text x="547" y="54" font-size="8.5" fill="#1e40af" font-weight="700" text-anchor="middle" font-family="monospace">Remediation ECO:</text>
            <text x="547" y="68" font-size="8" fill="#2563eb" text-anchor="middle" font-family="monospace">Insert DFF Loop-Breaker</text>
        </svg>`;
    } else if (isPwr) {
        return `
        <svg class="circuit-svg-canvas" viewBox="0 0 620 120" xmlns="http://www.w3.org/2000/svg">
            <rect width="620" height="120" fill="none"/>
            <text x="310" y="20" font-size="9.5" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">⚠️ SPICE IR-DROP VOLTAGE DROOP VIOLATION (CIRC-PWR-005)</text>
            <rect x="30" y="38" width="75" height="42" rx="4" fill="#eff6ff" stroke="#2563eb" stroke-width="2"/>
            <text x="67" y="56" font-size="10" fill="#1e40af" font-weight="700" text-anchor="middle" font-family="monospace">VDD Pad</text>
            <text x="67" y="70" font-size="8.5" fill="#2563eb" text-anchor="middle" font-family="monospace">1.000 V</text>
            <line x1="105" y1="59" x2="180" y2="59" stroke="#d97706" stroke-width="3"/>
            <path d="M 180 59 L 190 48 L 200 70 L 210 48 L 220 70 L 230 59" fill="none" stroke="#d97706" stroke-width="2"/>
            <text x="205" y="42" font-size="8.5" fill="#d97706" font-weight="700" text-anchor="middle" font-family="monospace">R=7.4Ω (M3)</text>
            <line x1="230" y1="59" x2="290" y2="59" stroke="#d97706" stroke-width="3"/>
            <circle cx="310" cy="59" r="14" fill="#fef2f2" stroke="#dc2626" stroke-width="2.5"/>
            <circle cx="310" cy="59" r="6" fill="#dc2626"/>
            <text x="310" y="90" font-size="9" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">V_act = 0.918 V (ΔV = 8.2% &gt; 5%)</text>
            <line x1="310" y1="59" x2="310" y2="76" stroke="#dc2626" stroke-width="2"/>
            <text x="350" y="72" font-size="8.5" fill="#b91c1c" font-family="monospace">I_load=42.5mA</text>
            <rect x="440" y="38" width="165" height="44" rx="4" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>
            <text x="522" y="55" font-size="8.5" fill="#15803d" font-weight="700" text-anchor="middle" font-family="monospace">Agans Rule 9 ECO:</text>
            <text x="522" y="69" font-size="8" fill="#166534" text-anchor="middle" font-family="monospace">Widen M4 Strap + 35pF Decap</text>
        </svg>`;
    } else {
        return `
        <svg class="circuit-svg-canvas" viewBox="0 0 620 120" xmlns="http://www.w3.org/2000/svg">
            <rect width="620" height="120" fill="none"/>
            <text x="310" y="20" font-size="9.5" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">⚠️ ${escapeHtml(h.rule_id)}: ${escapeHtml(h.category || "Circuit Defect")}</text>
            <rect x="40" y="42" width="120" height="38" rx="4" fill="#fef2f2" stroke="#dc2626" stroke-width="1.8"/>
            <text x="100" y="58" font-size="9.5" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">${escapeHtml(h.net || "TEST_PORT")}</text>
            <text x="100" y="71" font-size="8" fill="#dc2626" text-anchor="middle" font-family="monospace">${isFloat ? "0 Drivers (Floating)" : "Unauthenticated Port"}</text>
            <line x1="160" y1="61" x2="260" y2="61" stroke="#dc2626" stroke-width="2" stroke-dasharray="4 3"/>
            <rect x="260" y="40" width="90" height="42" rx="4" fill="#eff6ff" stroke="#3b82f6" stroke-width="1.8"/>
            <text x="305" y="58" font-size="9.5" fill="#1e3a8a" font-weight="700" text-anchor="middle" font-family="monospace">Core Logic</text>
            <text x="305" y="72" font-size="8" fill="#3b82f6" text-anchor="middle" font-family="monospace">${isFloat ? "X-State Injection" : "Trojan State Override"}</text>
            <rect x="420" y="40" width="175" height="42" rx="4" fill="#f0fdf4" stroke="#16a34a" stroke-width="1.5"/>
            <text x="507" y="56" font-size="8.5" fill="#15803d" font-weight="700" text-anchor="middle" font-family="monospace">Agans Rule 9 ECO:</text>
            <text x="507" y="70" font-size="8" fill="#166534" text-anchor="middle" font-family="monospace">${isFloat ? "Tie to VDD High Rail" : "Cryptographic eFuse Gate"}</text>
        </svg>`;
    }
}

function generateWaveformSVG(h, idx) {
    return `
    <svg class="circuit-svg-canvas" viewBox="0 0 620 125" xmlns="http://www.w3.org/2000/svg">
        <rect width="620" height="125" fill="none"/>
        <line x1="80" y1="15" x2="80" y2="115" stroke="#f1f5f9" stroke-width="1"/>
        <line x1="200" y1="15" x2="200" y2="115" stroke="#f1f5f9" stroke-width="1"/>
        <line x1="340" y1="15" x2="340" y2="115" stroke="#f1f5f9" stroke-width="1"/>
        <line x1="480" y1="15" x2="480" y2="115" stroke="#f1f5f9" stroke-width="1"/>

        <rect x="315" y="10" width="75" height="105" fill="rgba(239, 68, 68, 0.15)" stroke="#ef4444" stroke-dasharray="3 3"/>
        <text x="352" y="22" font-size="8.5" fill="#dc2626" font-weight="700" text-anchor="middle" font-family="monospace">Setup Violation (-0.420ns)</text>

        <text x="15" y="42" font-size="9" fill="#1e40af" font-weight="700" font-family="monospace">CLK_A</text>
        <path d="M 80 45 L 120 45 L 120 30 L 160 30 L 160 45 L 200 45 L 200 30 L 240 30 L 240 45 L 280 45 L 280 30 L 320 30 L 320 45 L 360 45" fill="none" stroke="#2563eb" stroke-width="2"/>

        <text x="15" y="72" font-size="9" fill="#9333ea" font-weight="700" font-family="monospace">CLK_B</text>
        <path d="M 80 75 L 135 75 L 135 60 L 175 60 L 175 75 L 215 75 L 215 60 L 255 60 L 255 75 L 295 75 L 295 60 L 335 60 L 335 75 L 375 75" fill="none" stroke="#9333ea" stroke-width="2"/>

        <text x="15" y="102" font-size="9" fill="#dc2626" font-weight="700" font-family="monospace">Data D</text>
        <path d="M 80 105 L 220 105 L 235 90 L 315 90" fill="none" stroke="#059669" stroke-width="2"/>
        <rect x="315" y="85" width="75" height="24" fill="rgba(220, 38, 38, 0.25)" stroke="#dc2626" stroke-width="1.5"/>
        <text x="352" y="100" font-size="8" fill="#991b1b" font-weight="700" text-anchor="middle" font-family="monospace">METASTABLE 'X'</text>
        <path d="M 390 95 L 430 95 L 440 105 L 580 105" fill="none" stroke="#059669" stroke-width="2"/>

        <text x="315" y="120" font-size="7.5" fill="#64748b" font-family="monospace">18420ps</text>
        <text x="385" y="120" font-size="7.5" fill="#64748b" font-family="monospace">18980ps</text>
    </svg>`;
}

function generateGdsiiSVG(h, idx) {
    return `
    <svg class="circuit-svg-canvas" viewBox="0 0 620 120" xmlns="http://www.w3.org/2000/svg">
        <rect width="620" height="120" fill="none"/>
        <rect x="20" y="12" width="580" height="96" rx="6" fill="#0f172a" stroke="#334155" stroke-width="2"/>
        <text x="35" y="28" font-size="8.5" fill="#64748b" font-family="monospace">CHIP DIE: [0, 0] ➔ [320.0, 160.0] µm</text>

        <line x1="60" y1="40" x2="240" y2="40" stroke="#3b82f6" stroke-width="2" opacity="0.6"/>
        <line x1="60" y1="75" x2="180" y2="75" stroke="#3b82f6" stroke-width="2" opacity="0.6"/>
        <line x1="120" y1="30" x2="120" y2="90" stroke="#10b981" stroke-width="2.5" opacity="0.7"/>
        <line x1="280" y1="30" x2="280" y2="90" stroke="#10b981" stroke-width="2.5" opacity="0.7"/>
        <line x1="40" y1="58" x2="570" y2="58" stroke="#f59e0b" stroke-width="4" opacity="0.8"/>
        <text x="530" y="54" font-size="7.5" fill="#f59e0b" font-family="monospace">M3 STRAP</text>

        <rect x="220" y="32" width="160" height="52" rx="4" fill="rgba(239, 68, 68, 0.22)" stroke="#ef4444" stroke-width="2" stroke-dasharray="4 2"/>
        <circle cx="220" cy="32" r="3" fill="#ef4444"/>
        <circle cx="380" cy="84" r="3" fill="#ef4444"/>
        <text x="300" y="55" font-size="9" fill="#fca5a5" font-weight="700" text-anchor="middle" font-family="monospace">CRITICAL DEFECT BBOX</text>
        <text x="300" y="70" font-size="8" fill="#fecaca" text-anchor="middle" font-family="monospace">[M3: 142.4, 88.0, 219.6, 104.2] µm</text>

        <rect x="440" y="80" width="12" height="6" fill="#3b82f6"/>
        <text x="456" y="86" font-size="7" fill="#94a3b8" font-family="monospace">M1</text>
        <rect x="480" y="80" width="12" height="6" fill="#10b981"/>
        <text x="496" y="86" font-size="7" fill="#94a3b8" font-family="monospace">M2</text>
        <rect x="520" y="80" width="12" height="6" fill="#f59e0b"/>
        <text x="536" y="86" font-size="7" fill="#94a3b8" font-family="monospace">M3</text>
    </svg>`;
}

function generateRtlSpanView(h, idx) {
    const isSta = h.rule_id === "CIRC-STA-001" || h.rule_id === "CIRC-CDC-002";
    const isLoop = h.rule_id === "CIRC-ERC-003";
    const isPwr = h.rule_id === "CIRC-PWR-005";

    let codeLines = "";
    if (isSta) {
        codeLines = `// Module: core_alu_pipeline (Verilog-2001)
always @(posedge clk_a) begin
    ff_launch_q &lt;= alu_in_data;
end

// CRITICAL TIMING PATH / ASYNC CROSSING:
<span class="code-err-line">assign alu_carry_n7 = (carry_chain &amp; lut_mux_out) + 8'h01; // Slack = -0.420 ns</span>

always @(posedge clk_b) begin // Asynchronous Clock Domain Crossing without 2-FF Sync!
    ff_capture_q &lt;= alu_carry_n7; // Risk of metastability
end`;
    } else if (isLoop) {
        codeLines = `// Module: seq_fsm_control (Combinational Loop)
wire net_loop_fwd, net_loop_mid, net_feedback_err;

assign net_loop_fwd = ~(state_in &amp; net_feedback_err);
assign net_loop_mid = ~net_loop_fwd;
<span class="code-err-line">assign net_feedback_err = ~(net_loop_mid | 1'b0); // CIRC-ERC-003: Zero register feedback!</span>`;
    } else if (isPwr) {
        codeLines = `// SPICE Power Delivery Network Definition
.SUBCKT core_power_mesh VDD_PAD GND_PAD
* M3 Branch Strap Resistance R=7.4 Ohms under 42.5 mA load
<span class="code-err-line">R_M3_BRANCH VDD_PAD VDD_M3_CORE 7.4  ; Voltage droop Delta_V = 0.082V &gt; 5%</span>
C_DECAP VDD_M3_CORE GND_PAD 2.0pF ; Insufficient decap
.ENDS`;
    } else {
        codeLines = `// Hardware Security &amp; ERC Checks
input wire jtag_tck_scan_en; // Test Port
<span class="code-err-line">assign internal_scan_enable = jtag_tck_scan_en; // CIRC-SEC-006: Unauthenticated bypass</span>`;
    }

    return `<div class="circuit-rtl-block">${codeLines}</div>`;
}

function switchVizTab(cardIdx, tabName) {
    const card = document.getElementById(`circ-card-${cardIdx}`);
    if (!card) return;
    card.querySelectorAll(".viz-tab-btn").forEach(btn => {
        btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    card.querySelectorAll(".viz-panel").forEach(p => {
        p.classList.toggle("active", p.dataset.panel === tabName);
    });
}

// ── Render Phase 2 Circuit Results ──────────────────────────────────────────
function renderCircuitResults(data) {
    const resultsContainer = document.getElementById("circuit-results");
    const countTotal = document.getElementById("stat-circ-total");
    const countCrit = document.getElementById("stat-circ-crit");
    const countViolet = document.getElementById("stat-circ-violet");
    const statStatus = document.getElementById("stat-circ-status");

    const highlights = data.highlights || [];

    let crit = 0, warn = 0, violet = 0;
    highlights.forEach(h => {
        const sev = (h.severity || "").toUpperCase();
        if (sev === "CRITICAL") crit++;
        else if (sev === "WARNING") warn++;
        else if (sev === "VIOLET_NET") violet++;
    });

    if (countTotal) countTotal.textContent = highlights.length;
    if (countCrit) countCrit.textContent = crit;
    if (countViolet) countViolet.textContent = violet;
    if (statStatus) {
        statStatus.textContent = crit > 0 ? "ACTION REQ" : (violet > 0 || warn > 0 ? "REVIEW" : "CLEAN");
        statStatus.style.color = crit > 0 ? "#dc2626" : (violet > 0 ? "#7c3aed" : (warn > 0 ? "#d97706" : "#16a34a"));
    }

    if (highlights.length === 0) {
        resultsContainer.innerHTML = `
            <div class="empty-state">
                <div class="empty-icon">✅</div>
                <p><strong>Netlist Verified!</strong><br>Zero timing violations, floating nets, CDC issues, or power drops. Design clean under Agans Rule 9.</p>
            </div>
        `;
        return;
    }

    let html = "";
    highlights.forEach((h, idx) => {
        const sevClass = (h.severity || "warning").toLowerCase();
        const views = h.cross_probe_views || {};

        const agansBadge = h.agans_badge || h.agans_rule || (
            h.rule_id === "CIRC-STA-001" ? "Rule 3: Quit Thinking and Look" :
            h.rule_id === "CIRC-ERC-004" ? "Rule 7: Check the Plug" :
            h.rule_id === "CIRC-CDC-002" ? "Rule 1: Understand the System" :
            h.rule_id === "CIRC-PWR-005" ? "Rule 7: Check the Plug" :
            "Rule 4: Divide and Conquer"
        );
        const agansMantra = h.agans_mantra || (
            h.rule_id === "CIRC-STA-001" ? "Stop guessing and theorizing. Look at the actual signals, bytes, and telemetry." :
            h.rule_id === "CIRC-ERC-004" ? "Question your assumptions. Always start with the simple, obvious basics first." :
            h.rule_id === "CIRC-PWR-005" ? "Verify power delivery rails and voltage drops before analyzing complex functional errors." :
            "Understand the system and isolate components before guessing causes."
        );
        const agansGuidance = h.agans_rationale || h.agans_summary || (
            h.rule_id === "CIRC-STA-001" ? "Observe actual picosecond waveform delays under Rule 3 and mathematically prove Slack >= 0.0 ns under Rule 9." :
            h.rule_id === "CIRC-ERC-004" ? "Verify that drivers and power supplies are plugged in before analyzing complex signal transitions." :
            h.rule_id === "CIRC-PWR-005" ? "Check power rail resistance and decouple current surges to prevent CMOS latch-up." :
            "Enforce strict asynchronous clock-domain crossing and synchronization contracts."
        );
        const agansChapter = h.agans_chapter || (
            h.rule_id === "CIRC-STA-001" ? 5 :
            h.rule_id === "CIRC-ERC-004" ? 9 :
            h.rule_id === "CIRC-PWR-005" ? 9 :
            h.rule_id === "CIRC-CDC-002" ? 3 : 6
        );

        const agansBannerHtml = `
            <div class="card-agans-section">
                <div class="card-agans-pill" onclick="toggleCardRule(this)" title="Click to view Agans Book Reference">
                    <span class="pill-icon">📖</span>
                    <span class="pill-title"><strong>${escapeHtml(agansBadge)}</strong> <span class="pill-chapter">${agansChapter ? `Ch. ${agansChapter}` : "Book Ref"}</span></span>
                    <span class="pill-toggle-arrow">▾</span>
                </div>
                <div class="card-agans-body" style="display: none;">
                    ${agansMantra ? `<div class="agans-mantra-text">"${escapeHtml(agansMantra)}"</div>` : ""}
                    ${agansGuidance ? `<div class="agans-guidance-text">💡 <strong>Agans Advice:</strong> ${escapeHtml(agansGuidance)}</div>` : ""}
                </div>
            </div>
        `;

        const isCircSecurity = (h.rule_id || "").includes("SEC") || (h.category || "").toLowerCase().includes("security") || (h.message || "").toLowerCase().includes("security") || (h.message || "").toLowerCase().includes("trojan");
        const circSecBadgeHtml = isCircSecurity ? `<span class="badge badge-security">🛡️ Hardware Security Alert</span>` : "";

        html += `
            <div class="diag-card ${sevClass}" id="circ-card-${idx}">
                <div class="diag-header">
                    <div class="diag-title">
                        <span class="badge ${sevClass}">${escapeHtml(h.severity)}</span>
                        <strong>${escapeHtml(h.category || "Circuit Defect")}</strong>
                        <span style="font-family: monospace; font-size: 11px; color: var(--text-dim);">${escapeHtml(h.rule_id)}</span>
                        ${circSecBadgeHtml}
                    </div>
                    <span class="diag-location">Net: ${escapeHtml(h.net || (h.circuit_probe && h.circuit_probe.net_names ? h.circuit_probe.net_names[0] : "N/A"))}</span>
                </div>

                <div class="diag-message">${escapeHtml(h.message)}</div>
                ${agansBannerHtml}

                <!-- 4-View Synchronized Cross-Probe Visualizer (Figure 2 in blueprint) -->
                <div class="circuit-viz-wrapper">
                    <div class="viz-tabs-bar">
                        <button type="button" class="viz-tab-btn active" data-tab="schematic" onclick="switchVizTab(${idx}, 'schematic')">📐 Gate Schematic (Cone)</button>
                        <button type="button" class="viz-tab-btn" data-tab="waveform" onclick="switchVizTab(${idx}, 'waveform')">⏱️ Digital Waveform (VCD)</button>
                        <button type="button" class="viz-tab-btn" data-tab="gdsii" onclick="switchVizTab(${idx}, 'gdsii')">🗺️ Silicon GDSII Layout</button>
                        <button type="button" class="viz-tab-btn" data-tab="rtl" onclick="switchVizTab(${idx}, 'rtl')">📄 RTL Hardware Span</button>
                    </div>

                    <div class="viz-panel active" data-panel="schematic">
                        ${generateSchematicSVG(h, idx)}
                    </div>
                    <div class="viz-panel" data-panel="waveform">
                        ${generateWaveformSVG(h, idx)}
                    </div>
                    <div class="viz-panel" data-panel="gdsii">
                        ${generateGdsiiSVG(h, idx)}
                    </div>
                    <div class="viz-panel" data-panel="rtl">
                        ${generateRtlSpanView(h, idx)}
                    </div>
                </div>

                <!-- 4-View Synchronized Coordinates -->
                <div class="probe-card" style="margin-top: 10px;">
                    <div style="font-size: 11px; font-weight: 700; color: #475569; margin-bottom: 8px;">
                        🔬 4-View Cross-Probe Coordinates (Agans Rule 3: Quit Thinking and Look):
                    </div>
                    <div class="probe-grid">
                        <div class="probe-item">
                            <span class="probe-label rtl">RTL Source Span</span>
                            <span class="probe-value">${escapeHtml(views.rtl_span || "N/A")}</span>
                        </div>
                        <div class="probe-item">
                            <span class="probe-label schematic">Schematic Net</span>
                            <span class="probe-value">${escapeHtml(views.schematic_net || (h.circuit_probe && h.circuit_probe.net_names ? h.circuit_probe.net_names[0] : "N/A"))}</span>
                        </div>
                        <div class="probe-item">
                            <span class="probe-label vcd">VCD Waveform Window</span>
                            <span class="probe-value">${escapeHtml(views.vcd_cursor_window || "18420ps - 18980ps")}</span>
                        </div>
                        <div class="probe-item">
                            <span class="probe-label gdsii">GDSII Layer &amp; Box</span>
                            <span class="probe-value">${escapeHtml(views.gdsii_box ? JSON.stringify(views.gdsii_box) : "[M3: 142.4, 88.0, 219.6, 104.2] µm")}</span>
                        </div>
                    </div>

                    ${(h.remediation_advice || (h.auto_remediation && h.auto_remediation.summary)) ? `
                        <div style="margin-top: 10px; padding: 8px 12px; background: #ecfccb; border: 1px solid #84cc16; border-radius: 6px; font-size: 11px; color: #1a2e05;">
                            <strong>ECO Remediation (Agans Rule 5 &amp; 9):</strong> ${escapeHtml(h.remediation_advice || h.auto_remediation.summary)}
                        </div>
                    ` : ""}

                    <div class="circuit-btn-row">
                        <button class="btn btn-primary btn-sm btn-verify-circuit-fix" data-rule="${escapeHtml(h.rule_id)}" data-card="${idx}" style="background: #15803d; border-color: #166534; font-size: 11px; padding: 4px 10px;">
                            <span>⚡</span> Remediate &amp; Verify (Agans Rule 9)
                        </button>
                    </div>
                </div>
            </div>
        `;
    });

    resultsContainer.innerHTML = html;

    // Attach per-card circuit fix handlers
    document.querySelectorAll(".btn-verify-circuit-fix").forEach(btn => {
        btn.addEventListener("click", () => verifyCircuitFixCard(btn));
    });
}

// ── Per-card Circuit Fix & Verify Handler (Agans Rule 9) ─────────────────────
async function verifyCircuitFixCard(btn) {
    const ruleId = btn.dataset.rule;
    const editor = document.getElementById("netlist-editor");
    if (!editor || !ruleId) return;

    let netlist;
    try {
        netlist = JSON.parse(editor.value);
    } catch (e) {
        alert("Invalid JSON format in Netlist Editor: " + e.message);
        return;
    }

    const origText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Verifying ECO...';

    try {
        const res = await fetch("/api/verify-fix", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                original_netlist: netlist,
                target_rule_id: ruleId
            })
        });

        if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
        const result = await res.json();

        if (result.patched_netlist) {
            editor.value = JSON.stringify(result.patched_netlist, null, 2);
            const gutter = document.getElementById("netlist-gutter");
            if (gutter) {
                const lines = editor.value.split("\n").length;
                let numbers = "";
                for (let i = 1; i <= lines; i++) numbers += i + "\n";
                gutter.textContent = numbers;
            }
        }

        const parentRow = btn.parentElement;
        if (result.verified) {
            parentRow.innerHTML = `
                <div style="padding: 6px 12px; background: #ecfdf5; border: 1.5px solid #10b981; border-radius: 6px; font-size: 11px; color: #065f46; font-weight: 700; display: inline-flex; align-items: center; gap: 6px;">
                    <span>✅</span> Agans Rule 9 Certified: ${escapeHtml(ruleId)} Remediated (0 Regressions)!
                </div>
            `;
            setTimeout(() => runCircuitAnalysis(), 1200);
        } else {
            btn.disabled = false;
            btn.innerHTML = origText;
            alert(result.message || "Remediation did not resolve the violation.");
        }
    } catch (err) {
        btn.disabled = false;
        btn.innerHTML = origText;
        alert("Error verifying circuit fix: " + err.message);
    }
}

// ── Full Circuit Auto-Remediation (Agans Rule 9) ────────────────────────────
async function autofixAllCircuit() {
    const editor = document.getElementById("netlist-editor");
    const btn = document.getElementById("btn-autofix-circuit");
    if (!editor || !btn) return;

    let netlist;
    try {
        netlist = JSON.parse(editor.value);
    } catch (e) {
        alert("Invalid JSON in Netlist Editor: " + e.message);
        return;
    }

    const origText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Applying ECOs...';

    try {
        const res = await fetch("/api/autofix-circuit", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ netlist: netlist })
        });

        if (!res.ok) throw new Error(`HTTP Error ${res.status}`);
        const result = await res.json();

        if (result.patched_netlist) {
            editor.value = JSON.stringify(result.patched_netlist, null, 2);
            const gutter = document.getElementById("netlist-gutter");
            if (gutter) {
                const lines = editor.value.split("\n").length;
                let numbers = "";
                for (let i = 1; i <= lines; i++) numbers += i + "\n";
                gutter.textContent = numbers;
            }
        }

        runCircuitAnalysis();
    } catch (err) {
        alert("Circuit Auto-Remediation Error: " + err.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = origText;
    }
}

// ── Rule Catalog Table ──────────────────────────────────────────────────────
function initCatalogToggle() {
    const section = document.querySelector(".catalog-section");
    const header = document.querySelector(".catalog-header");
    const icon = document.querySelector(".toggle-icon");
    if (!section || !header) return;

    header.addEventListener("click", () => {
        section.classList.toggle("collapsed");
        if (icon) {
            icon.textContent = section.classList.contains("collapsed") ? "▼" : "▲";
        }
    });
}

async function loadCatalogRules() {
    const tbody = document.getElementById("catalog-tbody");
    if (!tbody) return;

    try {
        const res = await fetch("/api/rules");
        const data = await res.json();
        const rules = data.rules || [];

        const countBadge = document.getElementById("catalog-rules-count");
        if (countBadge) countBadge.textContent = `${rules.length} Rules Loaded · Full Defence Suite`;

        let html = "";
        rules.forEach(r => {
            const ruleId = r.rule_id || "";
            const phase = r.phase || "";
            const category = r.category || r.bug_category || "";
            const predicate = r.detection_predicate || r.formal_detection_predicate || "";
            const fix = r.fix_strategy || r.automated_fix_strategy || "";
            const agansRule = r.agans_rule || "";
            const agansMantra = r.agans_mantra || "";
            const agansSummary = r.agans_summary || "";
            const phaseLabel = phase === "PHASE_1_CODE" ? "Phase 1: Code" : "Phase 2: Circuit";
            const phaseClass = phase === "PHASE_1_CODE" ? "info" : "purple";
            const isSec = ruleId.includes("SEC") || (r.tags && r.tags.includes("security"));
            const secTag = isSec ? `<span class="badge badge-security" style="margin-left: 6px;">🛡️ Security</span>` : "";

            html += `
                <tr>
                    <td class="col-rule"><code class="rule-code">${escapeHtml(ruleId)}</code></td>
                    <td class="col-phase"><span class="badge ${phaseClass}">${escapeHtml(phaseLabel)}</span></td>
                    <td class="col-category"><strong class="category-title">${escapeHtml(category)} ${secTag}</strong></td>
                    <td class="col-predicate"><div class="predicate-box">${escapeHtml(predicate)}</div></td>
                    <td class="col-fix"><div class="fix-box">${escapeHtml(fix)}</div></td>
                    <td class="col-agans">
                        ${agansRule ? `<div class="agans-badge"><span>📖</span> ${escapeHtml(agansRule)}</div>` : ""}
                        ${agansMantra ? `<div style="font-size: 11px; font-style: italic; color: #166534; font-weight: 700; margin-top: 4px;">"${escapeHtml(agansMantra)}"</div>` : ""}
                        ${agansSummary ? `<div class="agans-subtext" style="margin-top: 2px;">${escapeHtml(agansSummary)}</div>` : ""}
                    </td>
                </tr>
            `;
        });
        tbody.innerHTML = html;
    } catch (err) {
        console.error("Failed to load catalog rules:", err);
    }
}

// ── David J. Agans' 9 Rules Grid & Toggle ────────────────────────────────────
function initAgansToggle() {
    const section = document.getElementById("agans-ref-section");
    const header = document.getElementById("agans-ref-header");
    const body = document.getElementById("agans-ref-body");
    const icon = document.querySelector(".agans-toggle-icon");
    if (!section || !header || !body) return;

    header.addEventListener("click", () => {
        const isCollapsed = body.style.display === "none";
        body.style.display = isCollapsed ? "block" : "none";
        section.classList.toggle("collapsed", !isCollapsed);
        if (icon) {
            icon.textContent = isCollapsed ? "▲" : "▼";
        }
    });
}

async function loadAgansRules() {
    const grid = document.getElementById("agans-rules-grid");
    if (!grid) return;

    try {
        const res = await fetch("/api/agans-rules");
        const data = await res.json();
        const rules = data.rules || [];

        let html = "";
        rules.forEach(r => {
            const rememberList = (r.book_remember_rules || []).map(b => `<li>${escapeHtml(b)}</li>`).join("");

            html += `
                <div class="agans-card">
                    <div class="agans-card-header">
                        <span class="agans-rule-number">RULE ${r.rule_number} · CH. ${r.chapter_number || r.rule_number + 2}</span>
                        <span style="font-size: 11px; color: var(--color-cobalt); font-weight: 700; font-family: var(--font-mono);">${escapeHtml(r.telemetry_hook)}</span>
                    </div>
                    <div class="agans-card-title">${escapeHtml(r.title)}</div>
                    <div class="agans-mantra">"${escapeHtml(r.mantra)}"</div>
                    <p style="font-size: 12px; color: var(--text-muted); line-height: 1.5;">${escapeHtml(r.summary)}</p>
                    
                    ${r.key_quote ? `
                        <div style="font-size: 11.5px; font-style: italic; color: #475569; border-left: 2px solid #94a3b8; padding-left: 8px; margin: 4px 0;">
                            "${escapeHtml(r.key_quote)}"
                        </div>
                    ` : ""}

                    ${rememberList ? `
                        <div class="agans-remember-box">
                            <strong>Book Rules to Remember (Ch. ${r.chapter_number || r.rule_number + 2}):</strong>
                            <ul>
                                ${rememberList}
                            </ul>
                        </div>
                    ` : ""}

                    <div class="agans-section-block">
                        <div class="agans-section-label code-label">
                            <span>💻</span> Software Code Implementation:
                        </div>
                        <div class="agans-section-text">${escapeHtml(r.software_application)}</div>
                    </div>

                    <div class="agans-section-block">
                        <div class="agans-section-label circuit-label">
                            <span>🔌</span> Hardware Circuit Implementation:
                        </div>
                        <div class="agans-section-text">${escapeHtml(r.circuit_application)}</div>
                    </div>
                </div>
            `;
        });
        grid.innerHTML = html;
    } catch (err) {
        console.error("Failed to load Agans rules:", err);
    }
}

// ── Automated Fix Verification ──────────────────────────────────────────────
async function verifyFix(btn) {
    const diagId = btn.getAttribute("data-diagnostic-id");
    const ruleId = btn.getAttribute("data-rule-id");
    const patchDiff = decodeURIComponent(btn.getAttribute("data-patch"));
    const statusBox = document.getElementById(`verify-status-${diagId}`);

    const editor = document.getElementById("code-editor");
    if (!editor) return;
    const currentCode = editor.value;

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Verifying Fix...';

    try {
        const res = await fetch("/api/verify-fix", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                original_source: currentCode,
                source_code: currentCode,
                patch_diff: patchDiff,
                unified_diff: patchDiff,
                target_rule_id: ruleId,
                rule_id: ruleId,
                language: currentCode.includes("#include") ? "c" : "python"
            })
        });

        const data = await res.json();
        if (data.is_fixed || data.verified) {
            if (statusBox) {
                statusBox.innerHTML = `
                    <div class="verify-status-banner pass" style="margin-top: 10px; padding: 10px 14px; background: #ecfccb; border: 1.5px solid #84cc16; border-radius: 6px; font-size: 12px; color: #1a2e05; font-weight: 600;">
                        <strong>✅ Bug Fix Verified Successfully under Agans Rule 9!</strong><br>
                        Defect <code>${escapeHtml(ruleId)}</code> eliminated with clean test execution and 0 regressions.
                    </div>
                `;
            }
            if (data.patched_source) {
                editor.value = data.patched_source;
                const gutter = document.getElementById("code-gutter");
                if (gutter) {
                    const lines = data.patched_source.split("\n").length;
                    let numbers = "";
                    for (let i = 1; i <= lines; i++) numbers += i + "\n";
                    gutter.textContent = numbers;
                }
            }
            btn.innerHTML = '<span>✅</span> Verified Clean';
            btn.classList.remove("btn-secondary");
            btn.classList.add("btn-primary");
        } else {
            if (statusBox) {
                statusBox.innerHTML = `
                    <div class="verify-status-banner fail" style="margin-top: 10px; padding: 10px 14px; background: #fef2f2; border: 1.5px solid #fca5a5; border-radius: 6px; font-size: 12px; color: #991b1b;">
                        <strong>❌ Verification Failed:</strong> ${escapeHtml(data.message || "Bug persists in AST.")}
                    </div>
                `;
            }
            btn.disabled = false;
            btn.innerHTML = '<span>⚡</span> Retry Fix';
        }
    } catch (err) {
        alert("Verification failed: " + err.message);
        btn.disabled = false;
        btn.innerHTML = '<span>⚡</span> Apply Fix &amp; Verify';
    }
}

// ── 1-Click Auto-Fix All Defects ───────────────────────────────────────────
async function runAutofixAll() {
    const btn = document.getElementById("btn-autofix-all");
    const editor = document.getElementById("code-editor");
    if (!editor || !btn) return;

    const currentCode = editor.value;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Remediating All...';

    try {
        const res = await fetch("/api/autofix-all", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                source_code: currentCode,
                language: currentCode.includes("#include") ? "c" : "python"
            })
        });

        const data = await res.json();
        if (data.success && data.patched_source) {
            editor.value = data.patched_source;
            const gutter = document.getElementById("code-gutter");
            if (gutter) {
                const lines = data.patched_source.split("\n").length;
                let numbers = "";
                for (let i = 1; i <= lines; i++) numbers += i + "\n";
                gutter.textContent = numbers;
            }

            // Immediately re-run detection on fixed code to update diagnostics
            await runCodeAnalysis();

            // Display celebration banner
            const resultsContainer = document.getElementById("code-results");
            if (resultsContainer) {
                resultsContainer.insertAdjacentHTML("afterbegin", `
                    <div style="padding: 14px 18px; background: #f0fdf4; border: 2px solid #22c55e; border-radius: 8px; font-size: 13px; color: #14532d; font-weight: 700; margin-bottom: 12px; display: flex; align-items: center; gap: 10px;">
                        <span style="font-size: 20px;">🎉</span>
                        <div>
                            <div>All Defects Remediated &amp; Verified Clean!</div>
                            <div style="font-size: 11px; font-weight: 500; color: #166534;">${escapeHtml(data.message)}</div>
                        </div>
                    </div>
                `);
            }
        } else {
            alert("Remediation result: " + (data.message || data.error));
        }
    } catch (err) {
        alert("Auto-remediation failed: " + err.message);
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>⚡</span> Auto-Fix All Bugs';
    }
}

// ── Export SARIF v2.1.0 ─────────────────────────────────────────────────────
async function exportSarif() {
    const editor = document.getElementById("code-editor");
    if (!editor) return;

    try {
        const payload = {
            source_code: editor.value,
            filename: "source.py",
            language: editor.value.includes("#include") ? "c" : "python"
        };

        const res = await fetch("/api/export/sarif", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
        });

        const blob = await res.blob();
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `bug-audit-${Date.now()}.sarif`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        window.URL.revokeObjectURL(url);
    } catch (err) {
        alert("Failed to export SARIF: " + err.message);
    }
}

function escapeHtml(text) {
    if (!text) return "";
    return String(text)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


// ════════════════════════════════════════════════════════════════════════════
//  ADVANCED FEATURES v21.0
// ════════════════════════════════════════════════════════════════════════════

// ── Toast Notification System ────────────────────────────────────────────────
function showToast(message, type = "info", duration = 3000) {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const icons = { success: "✅", error: "❌", info: "ℹ️", warn: "⚠️" };
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `<span>${icons[type] || "ℹ️"}</span><span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = "0";
        toast.style.transform = "translateX(100%)";
        toast.style.transition = "all 0.3s";
        setTimeout(() => toast.remove(), 300);
    }, duration);
}

// ── Keyboard Shortcuts ────────────────────────────────────────────────────────
function initKeyboardShortcuts() {
    document.addEventListener("keydown", async (e) => {
        const isMac = navigator.platform.includes("Mac");
        const ctrl = isMac ? e.metaKey : e.ctrlKey;
        if (!ctrl) return;

        if (e.key === "Enter" && !e.shiftKey) {
            e.preventDefault();
            const btn = document.getElementById("btn-analyze-code");
            if (btn && !btn.disabled) { btn.click(); showToast("⚡ Running bug detection...", "info", 1500); }
        } else if (e.key === "F" && e.shiftKey) {
            e.preventDefault();
            const btn = document.getElementById("btn-autofix-all");
            if (btn && !btn.disabled) { btn.click(); showToast("🔧 Auto-fixing all bugs...", "info", 1500); }
        } else if (e.key === "k" || e.key === "K") {
            e.preventDefault();
            const editor = document.getElementById("code-editor");
            if (editor && document.activeElement !== editor) return;
            if (editor) { editor.value = ""; updateCharCounter(); updateLineNumbers("code-gutter", 1); showToast("🗑️ Editor cleared", "info", 1200); }
        } else if (e.key === "d" || e.key === "D") {
            e.preventDefault();
            showTab("tab-phase3");
            const btn = document.getElementById("btn-diff-compare");
            if (btn) btn.click();
        } else if (e.key === "/") {
            e.preventDefault();
            showTab("tab-phase3");
            const btn = document.getElementById("btn-run-review");
            if (btn) btn.click();
        } else if (e.key === "e" || e.key === "E") {
            e.preventDefault();
            exportSarif();
        }
    });
}

function showTab(tabId) {
    document.querySelectorAll(".tab-btn").forEach(t => {
        t.classList.toggle("active", t.getAttribute("data-tab") === tabId);
    });
    document.querySelectorAll(".tab-panel").forEach(p => {
        p.classList.toggle("active", p.id === tabId);
    });
}

// ── Real-time Analysis Toggle ─────────────────────────────────────────────────
function initRealtimeToggle() {
    const btn = document.getElementById("btn-toggle-realtime");
    const icon = document.getElementById("realtime-icon");
    const label = document.getElementById("realtime-label");
    if (!btn) return;

    btn.addEventListener("click", () => {
        SESSION.realtimeEnabled = !SESSION.realtimeEnabled;
        if (icon) icon.textContent = SESSION.realtimeEnabled ? "🟢" : "🔴";
        if (label) label.textContent = SESSION.realtimeEnabled ? "Live ON" : "Live OFF";
        btn.classList.toggle("active-realtime", SESSION.realtimeEnabled);
        showToast(SESSION.realtimeEnabled ? "🟢 Real-time analysis enabled" : "🔴 Real-time analysis disabled", "info", 1500);
    });

    // Attach debounced input listener to code editor
    const editor = document.getElementById("code-editor");
    if (editor) {
        editor.addEventListener("input", () => {
            if (!SESSION.realtimeEnabled) return;
            clearTimeout(SESSION.realtimeTimer);
            SESSION.realtimeTimer = setTimeout(() => {
                if (editor.value.trim().length > 30) runCodeAnalysis();
            }, 1200);
        });
    }
}

// ── Character Counter ─────────────────────────────────────────────────────────
function initCharCounter() {
    const editor = document.getElementById("code-editor");
    const counter = document.getElementById("char-counter");
    if (!editor || !counter) return;
    function update() {
        const chars = editor.value.length;
        const lines = editor.value.split("\n").length;
        counter.textContent = `${chars.toLocaleString()} chars · ${lines} lines`;
    }
    editor.addEventListener("input", update);
    update();
}

function updateCharCounter() {
    const editor = document.getElementById("code-editor");
    const counter = document.getElementById("char-counter");
    if (!editor || !counter) return;
    const chars = editor.value.length;
    const lines = editor.value.split("\n").length;
    counter.textContent = `${chars.toLocaleString()} chars · ${lines} lines`;
}

// ── Severity Filter ───────────────────────────────────────────────────────────
function initSeverityFilter() {
    const sel = document.getElementById("severity-filter");
    if (!sel) return;
    sel.addEventListener("change", () => {
        const val = sel.value;
        document.querySelectorAll(".diag-card").forEach(card => {
            const sev = (card.getAttribute("data-severity") || "").toUpperCase();
            card.classList.toggle("hidden-by-filter", val !== "all" && sev !== val);
        });
    });
}

// ── Result Search ─────────────────────────────────────────────────────────────
function initResultSearch() {
    const input = document.getElementById("result-search");
    if (!input) return;
    input.addEventListener("input", () => {
        const q = input.value.toLowerCase().trim();
        document.querySelectorAll(".diag-card").forEach(card => {
            const text = card.textContent.toLowerCase();
            card.classList.toggle("hidden-by-filter", q.length > 0 && !text.includes(q));
        });
    });
}

// ── Clear Editor ──────────────────────────────────────────────────────────────
function initClearEditor() {
    const btn = document.getElementById("btn-clear-editor");
    if (!btn) return;
    btn.addEventListener("click", () => {
        const editor = document.getElementById("code-editor");
        if (editor) { editor.value = ""; updateCharCounter(); updateLineNumbers("code-gutter", 1); }
        const results = document.getElementById("code-results");
        if (results) results.innerHTML = `<div class="empty-state"><div class="empty-icon">🔍</div><p><strong>Editor Cleared</strong><br>Paste new code and click Run Bug Detection.</p></div>`;
        ["stat-code-total","stat-code-crit","stat-code-warn"].forEach(id => { const el = document.getElementById(id); if (el) animateStatValue(el, 0); });
        const status = document.getElementById("stat-code-status");
        if (status) { status.textContent = "CLEAN"; status.style.color = "var(--color-success)"; }
        showToast("🗑️ Editor cleared", "info", 1200);
    });
}

// ── Copy Buttons ──────────────────────────────────────────────────────────────
function initCopyButtons() {
    const copyCode = document.getElementById("btn-copy-code");
    if (copyCode) {
        copyCode.addEventListener("click", () => {
            const editor = document.getElementById("code-editor");
            if (!editor || !editor.value) { showToast("Nothing to copy", "warn"); return; }
            navigator.clipboard.writeText(editor.value).then(() => showToast("📋 Code copied to clipboard", "success")).catch(() => showToast("Copy failed", "error"));
        });
    }
    const copyNetlist = document.getElementById("btn-copy-netlist");
    if (copyNetlist) {
        copyNetlist.addEventListener("click", () => {
            const editor = document.getElementById("netlist-editor");
            if (!editor || !editor.value) { showToast("Nothing to copy", "warn"); return; }
            navigator.clipboard.writeText(editor.value).then(() => showToast("📋 Netlist copied to clipboard", "success")).catch(() => showToast("Copy failed", "error"));
        });
    }
}

// ── Animated Stat Value ───────────────────────────────────────────────────────
function animateStatValue(el, newVal) {
    el.classList.remove("stat-pop");
    void el.offsetWidth;
    el.textContent = newVal;
    el.classList.add("stat-pop");
    setTimeout(() => el.classList.remove("stat-pop"), 350);
}

// ── Session History System ────────────────────────────────────────────────────
function saveToHistory(phase, code, language, bugs, summary) {
    const entry = {
        id: Date.now(),
        timestamp: new Date().toISOString(),
        phase,
        code: code.substring(0, 5000),
        language,
        bugs,
        summary,
        bugCount: bugs.length,
    };
    SESSION.history.unshift(entry);
    if (SESSION.history.length > 50) SESSION.history.pop();
    renderHistory();
}

function initHistory() {
    const clearBtn = document.getElementById("btn-clear-history");
    if (clearBtn) clearBtn.addEventListener("click", () => {
        SESSION.history = [];
        renderHistory();
        showToast("🗑️ History cleared", "info");
    });
    renderHistory();
}

function initExportHistory() {
    const btn = document.getElementById("btn-export-history");
    if (!btn) return;
    btn.addEventListener("click", () => {
        if (!SESSION.history.length) { showToast("No history to export", "warn"); return; }
        const blob = new Blob([JSON.stringify(SESSION.history, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url; a.download = `bug-history-${Date.now()}.json`;
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
        showToast("📥 History exported as JSON", "success");
    });
}

function renderHistory() {
    const container = document.getElementById("history-timeline");
    if (!container) return;
    if (!SESSION.history.length) {
        container.innerHTML = `<div class="empty-state"><div class="empty-icon">📜</div><p><strong>No Analysis History Yet</strong><br>Run analysis in Phase 1 or Phase 2 to build your session history.</p></div>`;
        return;
    }
    container.innerHTML = SESSION.history.map(entry => {
        const time = new Date(entry.timestamp).toLocaleTimeString();
        const date = new Date(entry.timestamp).toLocaleDateString();
        const phaseIcon = entry.phase === "phase1" ? "💻" : (entry.phase === "phase2" ? "🔌" : "🧪");
        const isClean = entry.bugCount === 0;
        return `
            <div class="history-entry ${entry.id === SESSION.selectedSnapshotId ? 'selected' : ''}" data-id="${entry.id}" onclick="selectSnapshot(${entry.id})">
                <div class="history-entry-header">
                    <div class="history-entry-title">
                        <span>${phaseIcon}</span>
                        ${escapeHtml(entry.phase.toUpperCase())} · ${escapeHtml(entry.language.toUpperCase())}
                    </div>
                    <div class="history-entry-time">${date} ${time}</div>
                </div>
                <div class="history-entry-meta">
                    <span class="history-badge ${isClean ? 'clean' : ''}">${isClean ? '✅ CLEAN' : `🐛 ${entry.bugCount} bug${entry.bugCount !== 1 ? 's' : ''}`}</span>
                    <span style="font-size:10px;color:var(--text-dim);">${escapeHtml(entry.summary || '').substring(0, 60)}</span>
                </div>
            </div>
        `;
    }).join("");
}

function selectSnapshot(id) {
    SESSION.selectedSnapshotId = id;
    renderHistory();
    const entry = SESSION.history.find(e => e.id === id);
    if (!entry) return;

    const viewer = document.getElementById("snapshot-viewer");
    const actions = document.getElementById("snapshot-actions");
    if (actions) actions.style.display = "flex";

    const bugList = entry.bugs.length > 0
        ? `<div style="margin-top:12px"><strong style="font-size:12px;">🐛 ${entry.bugs.length} Bugs Detected:</strong><ul style="margin:6px 0 0 16px;font-size:12px;line-height:1.8;">${entry.bugs.slice(0,10).map(b => `<li><code>${escapeHtml(b.rule_id || b.ruleId || "")}</code> — ${escapeHtml((b.message || "").substring(0, 80))}</li>`).join("")}</ul></div>`
        : `<div style="margin-top:10px;padding:8px 12px;background:#f0fdf4;border:1px solid #86efac;border-radius:6px;font-size:12px;color:#14532d;font-weight:600;">✅ No bugs detected — code is clean</div>`;

    if (viewer) {
        viewer.innerHTML = `
            <div style="margin-bottom:12px;">
                <div style="font-size:11px;font-weight:700;text-transform:uppercase;color:var(--text-dim);letter-spacing:0.5px;margin-bottom:6px;">
                    ${new Date(entry.timestamp).toLocaleString()} · ${escapeHtml(entry.phase.toUpperCase())} · ${escapeHtml(entry.language)}
                </div>
                <div class="snapshot-code-block">${escapeHtml(entry.code)}</div>
                ${bugList}
            </div>
        `;
    }

    // Wire restore and diff buttons
    const restoreBtn = document.getElementById("btn-restore-snapshot");
    if (restoreBtn) {
        restoreBtn.onclick = () => {
            const editor = document.getElementById("code-editor");
            if (editor) {
                editor.value = entry.code;
                updateCharCounter();
                updateLineNumbers("code-gutter", editor.value.split("\n").length);
                showTab("tab-phase1");
                showToast("🔄 Snapshot restored to editor", "success");
            }
        };
    }

    const diffBtn = document.getElementById("btn-snapshot-diff");
    if (diffBtn) {
        diffBtn.onclick = async () => {
            const editor = document.getElementById("code-editor");
            if (!editor) return;
            showTab("tab-phase3");
            const reviewEditor = document.getElementById("review-editor");
            const patchedEditor = document.getElementById("diff-patched-editor");
            if (reviewEditor) reviewEditor.value = entry.code;
            if (patchedEditor) patchedEditor.value = editor.value;
            await runDiffCompare();
        };
    }
}
window.selectSnapshot = selectSnapshot;

// ── Phase 3: Code Review ──────────────────────────────────────────────────────
function initPhase3() {
    const syncBtn = document.getElementById("btn-sync-from-editor");
    if (syncBtn) {
        syncBtn.addEventListener("click", () => {
            const src = document.getElementById("code-editor");
            const dst = document.getElementById("review-editor");
            if (!src || !dst) return;
            dst.value = src.value;
            updateLineNumbers("review-gutter", dst.value.split("\n").length);
            showToast("⬇️ Code synced from Phase 1 editor", "info");
        });
    }

    const runBtn = document.getElementById("btn-run-review");
    if (runBtn) runBtn.addEventListener("click", runCodeReview);

    const diffBtn = document.getElementById("btn-diff-compare");
    if (diffBtn) diffBtn.addEventListener("click", runDiffCompare);

    // Track review-editor line numbers
    const reviewEditor = document.getElementById("review-editor");
    if (reviewEditor) {
        reviewEditor.addEventListener("input", () => {
            updateLineNumbers("review-gutter", reviewEditor.value.split("\n").length);
        });
    }
}

async function runCodeReview() {
    const editor = document.getElementById("review-editor");
    const btn = document.getElementById("btn-run-review");
    const resultsContainer = document.getElementById("review-results");
    if (!editor || !btn || !resultsContainer) return;

    const code = editor.value.trim();
    if (!code) { showToast("No code to review. Paste code or sync from editor.", "warn"); return; }

    const langSel = document.getElementById("language-selector");
    const language = (langSel && langSel.value !== "auto") ? langSel.value : (code.includes("#include") ? "c" : "python");

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner"></span> Analyzing...';

    try {
        const res = await fetch("/api/analyze/review", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ source_code: code, language })
        });
        const data = await res.json();
        if (data.error) throw new Error(data.error);

        const m = data.metrics;

        // Update grade cards
        const gradeEl = document.getElementById("quality-grade");
        if (gradeEl) { gradeEl.textContent = m.quality_grade; gradeEl.className = `quality-grade-value grade-${m.quality_grade}`; }
        const scoreEl = document.getElementById("quality-score");
        if (scoreEl) scoreEl.textContent = `${m.quality_score}/100 score`;

        const metricMap = {
            "metric-complexity": `${m.cyclomatic_complexity} (${m.complexity_level})`,
            "metric-mi": `${m.maintainability_index} (${m.maintainability_grade})`,
            "metric-code-lines": `${m.code_lines}/${m.total_lines}`,
            "metric-comment": `${m.comment_ratio}%`,
            "metric-smells": m.code_smells,
            "metric-dupes": m.duplicate_blocks,
        };
        for (const [id, val] of Object.entries(metricMap)) {
            const el = document.getElementById(id);
            if (el) el.textContent = val;
        }

        // Complexity bar
        const barSection = document.getElementById("complexity-bar-section");
        const barFill = document.getElementById("complexity-bar-fill");
        const barLabel = document.getElementById("complexity-bar-label");
        if (barSection) barSection.style.display = "block";
        const complexityPct = Math.min(100, (m.cyclomatic_complexity / 40) * 100);
        const barColor = m.cyclomatic_complexity < 10 ? "#22c55e" : (m.cyclomatic_complexity < 20 ? "#d97706" : "#dc2626");
        if (barFill) { barFill.style.width = complexityPct + "%"; barFill.style.background = barColor; }
        if (barLabel) barLabel.textContent = `Complexity: ${m.cyclomatic_complexity} — ${m.complexity_level}`;

        // Render smells
        const smells = data.smells || [];
        const dupes = data.duplicates || [];
        let html = "";

        if (smells.length === 0 && dupes.length === 0) {
            html = `<div class="empty-state"><div class="empty-icon">✅</div><p><strong>No Code Smells Detected</strong><br>This code passes all quality heuristic checks.</p></div>`;
        } else {
            if (smells.length > 0) {
                html += `<div style="font-size:11px;font-weight:800;text-transform:uppercase;color:var(--text-dim);letter-spacing:0.5px;padding:12px 18px 6px;">Code Smells (${smells.length})</div>`;
                html += smells.map(s => `
                    <div class="smell-card smell-${s.severity}" data-severity="${s.severity}">
                        <div style="display:flex;justify-content:space-between;align-items:center;">
                            <span class="smell-type">${escapeHtml(s.type.replace(/_/g, " "))}</span>
                            <span class="smell-line-badge">Line ${s.line}</span>
                        </div>
                        <div style="font-size:12px;color:var(--text-main);">${escapeHtml(s.message)}</div>
                    </div>
                `).join("");
            }
            if (dupes.length > 0) {
                html += `<div style="font-size:11px;font-weight:800;text-transform:uppercase;color:var(--text-dim);letter-spacing:0.5px;padding:12px 18px 6px;">Duplicate Blocks (${dupes.length})</div>`;
                html += dupes.map(d => `
                    <div class="smell-card smell-INFO">
                        <div class="smell-type">DUPLICATE CODE</div>
                        <div style="font-size:12px;font-family:var(--font-mono);background:var(--bg-gutter);border-radius:4px;padding:4px 8px;overflow-x:auto;">${escapeHtml(d.line.substring(0, 100))}${d.line.length > 100 ? "…" : ""}</div>
                        <div style="font-size:11px;color:var(--text-dim);">Repeated <strong>${d.count}x</strong> across file</div>
                    </div>
                `).join("");
            }
        }

        resultsContainer.innerHTML = html;
        showToast(`🧪 Code review complete — Grade ${m.quality_grade} · ${m.cyclomatic_complexity} complexity`, "success");

        // Add to history
        saveToHistory("phase3", code, language, [], data.summary || "");
    } catch (err) {
        showToast("Code review failed: " + err.message, "error");
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>🧪</span> Run Code Review <kbd class="btn-kbd">Ctrl+/</kbd>';
    }
}

async function runDiffCompare() {
    const originalEl = document.getElementById("review-editor");
    const patchedEl = document.getElementById("diff-patched-editor");
    if (!originalEl || !patchedEl) return;

    const original = originalEl.value.trim();
    const patched = patchedEl.value.trim();
    if (!original || !patched) {
        showToast("Both 'Original' and 'Patched' code are needed for diff comparison.", "warn");
        return;
    }

    try {
        const langSel = document.getElementById("language-selector");
        const language = (langSel && langSel.value !== "auto") ? langSel.value : (original.includes("#include") ? "c" : "python");

        const res = await fetch("/api/analyze/diff", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ original, patched, language })
        });
        const data = await res.json();
        if (data.error) throw new Error(data.error);

        const output = document.getElementById("diff-output");
        const content = document.getElementById("diff-output-content");
        if (output) output.style.display = "block";
        if (content) {
            const netImprovement = data.net_improvement;
            content.innerHTML = `
                <div class="diff-stat-row">
                    <div class="diff-stat diff-added">➕ +${data.lines_added} lines added</div>
                    <div class="diff-stat diff-removed">➖ -${data.lines_removed} lines removed</div>
                    <div class="diff-stat" style="color:var(--text-dim);">📊 ${data.before_count} → ${data.after_count} bugs</div>
                    <div class="diff-stat" style="color:${netImprovement > 0 ? '#16a34a' : (netImprovement < 0 ? '#dc2626' : 'var(--text-dim)')};">
                        ${netImprovement > 0 ? `✅ ${netImprovement} bug(s) fixed` : (netImprovement < 0 ? `⚠️ ${-netImprovement} regression(s) introduced` : '➡️ No change')}
                    </div>
                </div>
                ${data.bugs_fixed.length > 0 ? `<div style="padding:4px 14px 8px;font-size:12px;color:#16a34a;font-weight:700;">✅ Fixed: ${data.bugs_fixed.map(r => `<code>${escapeHtml(r)}</code>`).join(", ")}</div>` : ""}
                ${data.bugs_introduced.length > 0 ? `<div style="padding:4px 14px 8px;font-size:12px;color:#dc2626;font-weight:700;">❌ Regressed: ${data.bugs_introduced.map(r => `<code>${escapeHtml(r)}</code>`).join(", ")}</div>` : ""}
                <details style="padding:0 14px 10px;">
                    <summary style="font-size:12px;font-weight:700;cursor:pointer;color:var(--text-dim);">📋 View unified diff</summary>
                    <pre style="font-size:11px;font-family:var(--font-mono);overflow-x:auto;background:var(--bg-gutter);border-radius:6px;padding:10px;margin-top:6px;white-space:pre-wrap;">${escapeHtml(data.unified_diff)}</pre>
                </details>
            `;
        }
        showToast(`📊 Diff: ${data.net_improvement >= 0 ? "+" : ""}${data.net_improvement} bug improvement`, data.net_improvement >= 0 ? "success" : "warn");
    } catch (err) {
        showToast("Diff comparison failed: " + err.message, "error");
    }
}

// ── Override runCodeAnalysis to also save to history ─────────────────────────
const _origRunCodeAnalysis = typeof runCodeAnalysis === 'function' ? runCodeAnalysis : null;

// Patch renderCodeResults to add data-severity attribute for filtering
const _origRenderCodeResults = typeof renderCodeResults === 'function' ? renderCodeResults : null;

// Hook into code analysis to add history tracking
// (called after the existing runCodeAnalysis function assigns results)
function afterCodeAnalysis(highlights, code, language) {
    if (highlights && Array.isArray(highlights)) {
        saveToHistory("phase1", code, language, highlights, `${highlights.length} bug(s) detected`);
    }
}

// Hook into circuit analysis to save history
function afterCircuitAnalysis(highlights, netlist) {
    if (highlights && Array.isArray(highlights)) {
        saveToHistory("phase2", JSON.stringify(netlist, null, 2).substring(0, 2000), "json", highlights, `${highlights.length} circuit violation(s)`);
    }
}

// Export these for the main analysis functions to call
window.afterCodeAnalysis = afterCodeAnalysis;
window.afterCircuitAnalysis = afterCircuitAnalysis;
window.saveToHistory = saveToHistory;
window.showToast = showToast;
window.animateStatValue = animateStatValue;
window.updateCharCounter = updateCharCounter;
