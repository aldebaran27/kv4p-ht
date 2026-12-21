#!/usr/bin/env python3
"""Re-implements codec2's generate_codebook.c output (data conversion only)."""
import re, struct, sys

FLOAT_RE = re.compile(r'[-+]?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?')

def tokens(path):
    for line in open(path):
        pos = 0
        while True:
            m = re.compile(r'[0-9.\-]').search(line, pos)
            if not m:
                break
            f = FLOAT_RE.match(line, m.start())
            if not f:            # e.g. a lone '-': C would not advance; skip it
                pos = m.start() + 1
                continue
            yield float(f.group(0))
            pos = f.end()

def f32(x):
    return struct.unpack('f', struct.pack('f', x))[0]

def gen(array_name, files, labels):
    out = ["/* THIS IS A GENERATED FILE. Edit generate_codebook.c and its input */\n\n",
           "/*\n * This intermediary file and the files that used to create it are under \n",
           " * The LGPL. See the file COPYING.\n */\n\n", '#include "defines.h"\n\n']
    books = []
    for i, (path, label) in enumerate(zip(files, labels)):
        t = tokens(path)
        k = int(f32(next(t))); m = int(f32(next(t)))
        vals = [f32(next(t)) for _ in range(k * m)]
        books.append((k, m))
        out.append("  /* %s */\n" % label)
        out.append("#ifdef __EMBEDDED__\nstatic const float codes%d[] = {\n#else\nstatic float codes%d[] = {\n#endif\n" % (i, i))
        for j, v in enumerate(vals):
            out.append("  %g" % v)
            if j < len(vals) - 1: out.append(",")
            if (j + 1) % k == 0: out.append("\n")
        out.append("};\n")
    out.append("\nconst struct lsp_codebook %s[] = {\n" % array_name)
    import math
    for i, ((k, m), label) in enumerate(zip(books, labels)):
        log2m = int(round(math.log(m) / math.log(2)))  # roundf(log(m)/log(2))
        out.append("  /* %s */\n  {\n    %d,\n    %d,\n    %d,\n    codes%d\n  },\n" % (label, k, log2m, m, i))
    out.append("  { 0, 0, 0, 0 }\n};\n")
    return "".join(out)

if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    D = src + "/codebook/"
    sets = {
        "codebook.c": ("lsp_cb", ["lsp%d.txt" % i for i in range(1, 11)]),
        "codebookd.c": ("lsp_cbd", ["dlsp%d.txt" % i for i in range(1, 11)]),
        "codebookjmv.c": ("lsp_cbjmv", ["lspjmv1.txt", "lspjmv2.txt", "lspjmv3.txt"]),
        "codebookge.c": ("ge_cb", ["gecb.txt"]),
        "codebooknewamp1.c": ("newamp1vq_cb", ["train_120_1.txt", "train_120_2.txt"]),
        "codebooknewamp1_energy.c": ("newamp1_energy_cb", ["newamp1_energy_q.txt"]),
    }
    for fname, (arr, files) in sets.items():
        text = gen(arr, [D + f for f in files], ["codebook/" + f for f in files])
        open(dst + "/" + fname, "w").write(text)
        print(fname, len(text))
