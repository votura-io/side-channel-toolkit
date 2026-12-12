#!/usr/bin/env python3
"""Reads the assembly of the probes in embedded/probes and fails if a probe has a conditional
branch, or a block of conditional execution (Thumb-2's `it`), outside the loops over public
lengths of the slice and table probes and over the shares, bits and random words of the masking
gadgets and the shuffle. On RISC-V it also fails on an instruction outside the list
of Zkt, apart from loads and stores (at the public addresses of the arguments), those loops, and
calls of `memset`, `memcpy` and `memmove`, whose time depends on a public length.

    probe-branches.py LABEL FILE.s
"""

import re
import sys

COND = re.compile(
    r"^\s+("
    r"b(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)(\.[nw])?"  # Arm
    r"|cbn?z|it[te]{0,3}"  # Thumb-2
    r"|b\.(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)|tbn?z"  # AArch64
    r"|b(eq|ne|lt|ge|ltu|geu|gt|le|gtu|leu)z?|b(eqz|nez|ltz|gez|lez|gtz)"  # RISC-V
    r"|j(?!mp)[a-z]+"  # x86
    r")\b"
)
# Zkt's list (RVI arithmetic, logic, shifts, comparisons, their W and immediate forms,
# multiplication) and the pseudo-instructions that stand for them.
ZKT = set(
    """lui auipc addi slti sltiu xori ori andi slli srli srai add sub sll slt sltu xor srl sra or
    and addiw slliw srliw sraiw addw subw sllw srlw sraw mul mulh mulhsu mulhu mulw mv li not neg
    negw seqz snez sltz sgtz sext.w zext.b zext.h zext.w nop""".split()
)
MEMORY = set("lb lbu lh lhu lw lwu ld sb sh sw sd".split())
CONTROL = set("ret j jr".split())
# Calls of the fills and copies of the runtime, whose time depends on their length alone, public
# in the probes: ct-asmcheck checks that their addresses and lengths are.
HELPERS = set("memset memcpy memmove".split())


def main():
    label, path = sys.argv[1], sys.argv[2]
    riscv = label.startswith("riscv")
    probes, current = {}, None
    for line in open(path):
        start = re.match(r"^_?(p_[a-z_0-9]+):", line)
        if start:
            current = start.group(1)
            probes[current] = []
            continue
        if current and re.match(r"^\s*\.(cfi_endproc|size|fnend)\b", line):
            current = None
            continue
        if current and re.match(r"^\s+[a-z]", line) and not line.strip().startswith("."):
            probes[current].append(line.strip())
    if len(probes) < 30:
        print(f"{label}: only {len(probes)} probes found in {path}")
        return 2
    failed = 0
    for name, lines in sorted(probes.items()):
        # The slice and table probes loop over public lengths, and the masking gadgets and the
        # shuffle over their shares, the bits of a word and their random words, all public counts.
        loop = "slices" in name or "lookup" in name
        loop |= name.startswith(("p_mod_", "p_mask_", "p_shuffle_"))
        bad = []
        for text in lines:
            op = text.split()[0]
            if COND.match("\t" + text):
                if not (loop and not op.startswith("it")):
                    bad.append(text)
            elif op == "call" and text.split()[-1] in HELPERS:
                continue
            elif riscv and op not in ZKT and op not in MEMORY and op not in CONTROL:
                bad.append(text)
        if bad:
            failed += 1
            print(f"FAIL  {label} {name}: {bad[:3]}")
    print(f"{label}: {len(probes)} probes, {failed} with a conditional branch or an instruction "
          f"outside the rules")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
