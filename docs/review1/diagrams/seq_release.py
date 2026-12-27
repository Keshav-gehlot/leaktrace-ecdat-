"""Draws the key-release sequence diagram (seq_release.png). Run: python seq_release.py"""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

actors = ["Document owner\n(distributor)", "Transparency\nlog", "Log operator", "Witnesses\n(k of n)", "Key-release\ngate", "Recipient"]
msgs = [  # (from, to, text, style)
    (0, 4, "1. register document key (AES-256-GCM)", "-"),
    (0, 1, "2. append receipt signed by recipient and distributor", "-"),
    (1, 0, "3. log index", "--"),
    (0, 5, "4. receipt + ciphertext", "-"),
    (2, 1, "5. read size and root", "-"),
    (2, 3, "6. signed tree head + consistency proof", "-"),
    (3, 3, "7. check signature, no rollback, no fork", "self"),
    (3, 5, "8. cosignatures", "--"),
    (5, 1, "9. request inclusion proof for index", "-"),
    (1, 5, "10. inclusion proof", "--"),
    (5, 4, "11. ReleaseRequest(receipt, head, cosignatures, proof)", "-"),
    (4, 4, "12. six checks (see gate decision diagram)", "self"),
    (4, 5, "13. document key, or GateRefused(reason)", "--"),
    (5, 5, "14. decrypt document", "self"),
]
W, gap = 2.6, 0.62
CLEAR = dict(fc="white", ec="none", pad=0.2)       # no line runs through the words
fig, ax = plt.subplots(figsize=(10.4, 6.2))
top = gap * (len(msgs) + 1)
for i, a in enumerate(actors):
    x = i * W
    ax.add_patch(plt.Rectangle((x - 0.95, top), 1.9, 0.75, fc="#dbeaf5", ec="#333"))
    ax.text(x, top + 0.37, a, ha="center", va="center", fontsize=8.5)
    ax.plot([x, x], [0, top], color="#999", lw=1, ls=(0, (4, 3)))
for n, (a, b, t, s) in enumerate(msgs, 1):
    y = top - n * gap
    xa, xb = a * W, b * W
    if s == "self":
        ax.annotate("", xy=(xa + 0.04, y - 0.2), xytext=(xa + 0.04, y + 0.16),
                    arrowprops=dict(arrowstyle="-|>", connectionstyle="arc3,rad=-1.6", color="#7a4b00", shrinkA=0, shrinkB=0, mutation_scale=8))
        ax.text(xa + 0.5, y - 0.02, t, fontsize=8.5, va="center", color="#7a4b00", bbox=CLEAR)
    else:
        ax.annotate("", xy=(xb, y), xytext=(xa, y),
                    arrowprops=dict(arrowstyle="-|>", color="#333", ls="--" if s == "--" else "-"))
        ax.text((xa + xb) / 2, y + 0.15, t, ha="center", fontsize=8.5, bbox=CLEAR)
ax.text(-1, -0.6, "Legend: solid arrow = request / message · dashed arrow = reply · curved arrow = local check\n"
        "boxes = system parts (Sprint 1 code: receipts.py, merkle.py, witness.py, gate.py)", fontsize=8.5, va="top", color="#333")
ax.set_xlim(-1.2, W * (len(actors) - 1) + 1.2)
ax.set_ylim(-1.2, top + 0.9)
ax.axis("off")
ax.set_title("Low-level design: key-release sequence", fontsize=14)
fig.savefig("seq_release.png", dpi=200, bbox_inches="tight")
