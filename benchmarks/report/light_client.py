"""Recover the committee commitment from the certificate and one proof."""

from protocol_art import (
    Card,
    BLUE,
    DARK,
    INK,
    SUB,
    LINE,
    TINT,
    WHITE,
    SLATE,
    MID,
    PALE,
    SOFT,
    GREEN,
    VOID,
    MINT,
)

STEM = "05-consensus/wots-c-light-clients"
TITLE = "WOTS+C  /  Light client verification"
ALT = (
    "Epoch 7, four validators. A full node sends the proposal for block X, its finalization certificate "
    "and a Merkle proof. The light client recovers one registered root per signer from the votes. "
    "For each signer the proof supplies the sibling hash for the pair of registered roots, identity and label. "
    "The client binds those to the signer index and recovers leaves A, B and D. The shared proof supplies "
    "C’s missing leaf hash. C contributes no vote. Combining the four leaves gives the committee root. "
    "Hashing it with the suite, tree parameters and validator count gives the 32-byte super root. "
    "The client accepts X with a valid quorum and a match to its trusted root for epoch 7."
)


def draw(stem=STEM, scope="Simplex"):
    p = Card(TITLE, scope + "  /  Epoch 7", "Checkpoint  ·  super root + count")
    p.heading(32, 141, 1, "From a full node", 288)
    p.heading(375, 141, 2, "Rebuild the super root", 463)
    p.heading(866, 141, 3, "Check the match", 303)

    # The certificate remains intact. The proof is additional data.
    p.mini_cert(67, 195)
    p.txt(177, 346, "Finalization certificate", 19, "s", BLUE)
    p.txt(177, 381, "+", 28, "b", MID)
    p.panel(49, 411, 257, 116, PALE, SOFT)
    p.txt(177, 435, "Merkle proof", 21)
    for i in range(3):
        p.hash(76 + i * 29, 475, 23, BLUE, TINT, BLUE)
    p.txt(158, 475, "IDs and paths", 17, "s", SUB, 134, "left")
    p.hash(105, 508, 23, WHITE, SLATE, SLATE)
    p.txt(158, 508, "C’s leaf hash", 17, "s", SUB, 134, "left")

    # Only C's leaf comes wholly from the shared validator proof.
    xs = (410, 530, 650, 770)
    for i, x in enumerate(xs):
        if i == 2:
            p.panel(x - 39, 191, 78, 50, PALE, SLATE, 4, 1.5, True)
            p.hash(x - 15, 216, 25, WHITE, SLATE, SLATE)
            p.txt(x + 16, 216, "C", 22, "b", SLATE)
        else:
            p.actor(x, 216, "ABCD"[i], BLUE, 24)
        p.txt(x, 264, "Proof" if i == 2 else "Signer", 17, "s", SLATE if i == 2 else BLUE)
    for a, b in ((410, 530), (650, 770)):
        mid = (a + b) / 2
        p.link([(a, 280), (a, 301), (b, 301), (b, 280)], MID, 2.4)
        p.link([(mid, 301), (mid, 325)], MID, 2.4)
        p.hash(mid, 330, 33, BLUE, TINT, BLUE)
    p.link([(470, 347), (470, 369), (710, 369), (710, 347)], SLATE, 2.5)
    p.arrow(590, 369, 590, 387, SLATE, 2.5)
    p.box(590, 405, 213, 37, "Committee root", PALE, INK, 20, "s", SOFT)
    p.arrow(590, 424, 590, 465, BLUE)
    p.txt(605, 444, "+ suite and count", 17, "s", SUB, 190, "left")
    p.panel(451, 469, 278, 63, TINT, BLUE, 4, 1.7)
    p.fingerprint(530, 500, 7, 12)
    p.txt(651, 500, "R7", 24, "b", BLUE)
    p.txt(784, 500, "=", 43, "b", BLUE)

    # The checkpoint is trusted separately, independent of the peer's answer.
    p.panel(862, 184, 288, 363, DARK, r=18)
    p.panel(869, 191, 274, 349, WHITE, r=13)
    p.panel(975, 199, 62, 5, MID, r=2.5)
    p.txt(1006, 239, "Light client", 23)
    p.link([(889, 261), (1123, 261)], LINE, 1.3)
    p.txt(1006, 294, "Epoch 7", 24, "b", DARK)
    for i, letter in enumerate("ABCD"):
        x = 943 + i * 42
        p.disk(x, 331, 7, SLATE)
        p.path(f"M{x - 12} 354 C{x - 12} 335 {x + 12} 335 {x + 12} 354 Z", SLATE, 1.2, SLATE)
    p.txt(1006, 382, "4 validators", 20, "s", SLATE)
    p.link([(889, 406), (1123, 406)], LINE, 1.3)
    p.txt(1006, 438, "Trusted R7 · 32 B", 20, "s", BLUE)
    p.fingerprint(1006, 500, 7, 12)

    p.panel(32, 574, 1136, 62, TINT, r=2)
    p.check(70, 605, 16)
    p.txt(199, 605, "3 of 4 votes", 22)
    p.txt(368, 605, "+", 25, "b", SLATE)
    p.check(451, 605, 16)
    p.txt(619, 605, "Matching super root", 22)
    p.arrow(784, 605, 865, 605)
    p.cube(914, 604, 16)
    p.txt(1050, 605, "Block X finalized", 22, "s", BLUE)
    return p.publish(stem, ALT)
