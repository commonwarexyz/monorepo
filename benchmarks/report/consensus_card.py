"""From a one-time signing key to a Simplex finalization certificate."""

from protocol_art import (
    Card,
    BLUE,
    INK,
    SUB,
    TINT,
    WHITE,
    PALE,
    SLATE,
    SOFT,
    MID,
    LINE,
    GREEN,
    DARK,
    WASH,
    VOID,
)

STEM = "05-consensus/wots-c-consensus"
TITLE = "WOTS+C  /  From votes to finality"
ALT = (
    "Simplex, epoch 7. Each validator has 16 one-time keys split across two registered roots. "
    "A signs a Finalize vote for block X with slot 5. The vote carries its slot, a WOTS+C signature and "
    "three sibling hashes. A verifier recovers key 5 and combines it with the hash at slot 4, the hash "
    "of keys 6 and 7, and the hash of keys 0 through 3 to check A’s registered root 0. "
    "B and D sign the same proposal using their own slots 2 and 9. C is absent. "
    "A, B and D form the three-of-four quorum. The certificate holds the signer bitmap and the three "
    "vote signatures, including their paths. Each new vote spends a new key."
)


def draw(stem=STEM, scope="Simplex"):
    p = Card(TITLE, scope + "  /  W256  /  Epoch 7", "2 roots × 8 keys per validator")
    p.heading(32, 141, 1, "A’s one-time keys", 437)
    p.heading(515, 141, 2, "Votes for block X", 310)
    p.heading(880, 141, 3, "3 of 4 finalize", 290)
    p.rect(490, 124, 1, 391, LINE)

    # Highlight the three siblings needed to check slot 5 against the first root.
    yy = [423, 353, 282, 210]
    levels = [[62 + 53 * i for i in range(8)]]
    for _ in range(3):
        prev = levels[-1]
        levels.append([(a + b) / 2 for a, b in zip(prev[::2], prev[1::2])])
    for depth in range(3):
        for idx, x in enumerate(levels[depth]):
            parent = levels[depth + 1][idx // 2]
            my = (yy[depth] + yy[depth + 1]) / 2
            p.link([(x, yy[depth]), (x, my), (parent, my), (parent, yy[depth + 1])], SOFT, 2)
    for depth in range(3):
        idx = 5 >> depth
        mx = levels[depth + 1][idx // 2]
        my = (yy[depth] + yy[depth + 1]) / 2
        x = levels[depth][idx]
        sx = levels[depth][idx ^ 1]
        p.link([(sx, yy[depth]), (sx, my), (mx, my)], SLATE, 2.2)
        p.link([(x, yy[depth]), (x, my), (mx, my), (mx, yy[depth + 1])], BLUE, 3.4)
    for d in range(3):
        for i, x in enumerate(levels[d]):
            if i == (5 >> d) ^ 1:
                p.hash(x, yy[d], 32, WHITE, SLATE, SLATE)
            elif i == 5 >> d:
                if d == 0:
                    p.panel(x - 21, yy[d] - 19, 42, 38, BLUE, r=3)
                    p.key(x, yy[d], WHITE, 0.82)
                else:
                    p.disk(x, yy[d], 9, BLUE, WHITE, 2)
            elif not d:
                p.panel(x - 20, yy[d] - 18, 40, 36, PALE, SOFT, 3, 1.2)
                p.key(x, yy[d], MID, 0.77)
            else:
                p.disk(x, yy[d], 7, WHITE, SOFT, 2.5)
            if not d:
                p.txt(x, 463, i, 18, "b", BLUE if i == 5 else SUB)
    p.box(levels[-1][0], 210, 202, 43, "Registered root 0", TINT, BLUE, 20, edge=BLUE)
    p.key(69, 502, BLUE, 0.76)
    p.txt(94, 502, "Signing slot", 17, "s", SUB, 135, "left")
    p.hash(258, 502, 22, WHITE, SLATE, SLATE)
    p.txt(281, 502, "Proof hash", 17, "s", SUB, 148, "left")

    # Only the three signers contribute to the certificate.
    ys = (211, 296, 381, 466)
    for name, slot, y in zip("ABCD", (5, 2, None, 9), ys):
        if slot is not None:
            p.actor(544, y, name)
            p.txt(636, y, "Slot " + str(slot), 21, "b", INK)
            p.arrow(693, y, 725, y, BLUE, 2)
            p.vote(762, y)
            p.link([(795, y), (828, y)], BLUE, 2.4)
        else:
            p.actor(544, y, "C", MID)
            p.txt(636, y, "No vote", 20, "s", SUB)
            p.link([(700, y), (786, y)], SOFT, 2, False, True)
    p.link([(828, ys[0]), (828, ys[-1])], BLUE, 2.4)
    p.arrow(828, 338, 880, 338)
    for y in (ys[0], ys[1], ys[3]):
        p.disk(828, y, 3.4, BLUE)

    # Show the bitmap in participant order and one signature for every set bit.
    p.panel(898, 203, 254, 298, PALE, SOFT)
    p.panel(891, 196, 254, 298, WHITE, SOFT)
    p.panel(884, 189, 254, 298, WHITE, SLATE, 5, 2)
    p.panel(885, 190, 252, 57, TINT, r=4)
    p.txt(1011, 219, "Certificate", 24, "s", BLUE)
    for i, name in enumerate("ABCD"):
        x = 927 + 56 * i
        p.txt(x, 274, name, 17, "b", SUB)
        p.box(
            x,
            308,
            45,
            36,
            "0" if i == 2 else "1",
            VOID if i == 2 else BLUE,
            SLATE if i == 2 else WHITE,
            21,
            "b",
        )
    for j, name in enumerate("ABD"):
        y = 355 + 42 * j
        p.txt(918, y, name, 18, "b", SLATE)
        p.txt(947, y, (5, 2, 9)[j], 17, "b", BLUE)
        p.sig(995, y, BLUE, 0.88)
        for k in range(3):
            p.panel(1041 + 24 * k, y - 8, 16, 16, SLATE, r=2)
    p.check(1123, 477, 26, GREEN)

    # The entry includes the slot and path, separately from the signer bitmap.
    p.panel(32, 543, 1136, 89, TINT, r=2)
    p.txt(54, 573, "A’s vote proof", 21, "s", INK, 180, "left")
    p.txt(54, 604, "324 B", 20, "b", BLUE, 150, "left")
    p.rect(235, 559, 1, 58, SOFT)
    p.key(289, 587, BLUE, 0.96)
    p.txt(385, 587, "Slot 5 · 4 B", 20, "s", INK)
    p.txt(474, 587, "+", 25, "b", MID)
    p.sig(528, 588, BLUE, 0.94)
    p.txt(676, 587, "Signature · 272 B", 20)
    p.txt(799, 587, "+", 25, "b", MID)
    for x in (864, 896, 928):
        p.hash(x, 587, 25, WHITE, SLATE, SLATE)
    p.txt(1050, 587, "3 hashes · 48 B", 20)
    alt = (
        ALT
        if scope == "Simplex"
        else ALT.replace("Simplex, epoch", "Epoch").replace(
            "a Finalize vote", "a finalization vote"
        )
    )
    return p.publish(stem, alt)
