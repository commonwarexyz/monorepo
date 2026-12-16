"""An application that commits the next epoch configuration in its boundary header."""

from protocol_art import (
    Card,
    BLUE,
    INK,
    SUB,
    SLATE,
    DARK,
    TINT,
    PALE,
    VOID,
    MINT,
    WHITE,
    SOFT,
    LINE,
    MID,
    GREEN,
)

STEM = "05-consensus/wots-c-epoch-handoff"
TITLE = "WOTS+C  /  Crossing an epoch boundary"
ALT = (
    "An application can put the next epoch, super root and validator count in each boundary header. "
    "Here A, B, D and E sign their epoch 8 registrations with their identity keys. Each registration "
    "binds the epoch, suite, label and two roots. The approved set yields super root R8. "
    "The outgoing epoch 7 committee finalizes a boundary block committing to epoch 8, R8 and four validators. "
    "The light client verifies that header and its proof against trusted R7 and the epoch 7 count. "
    "Only then does it use R8 and the new count to verify epoch 8. One certified boundary header is needed "
    "for each transition from a trusted checkpoint."
)


def draw(stem=STEM):
    p = Card(TITLE, "Application example", "Epoch 7 → Epoch 8")
    p.heading(32, 141, 1, "Register for epoch 8", 343)
    p.heading(432, 141, 2, "Certify the handoff", 338)
    p.heading(839, 141, 3, "Update the client", 307)

    # Registrations use identity keys. Committee leaves commit to the approved entries.
    p.key(57, 198, SLATE, 0.77)
    p.txt(215, 198, "Identity signatures", 20, "s", SUB)
    for i, name in enumerate("ABDE"):
        x = 69 + 86 * i
        p.actor(x, 248, name, BLUE, 21)
        p.sig(x, 292, SLATE, 0.65)
        for s in [-1, 1]:
            p.hash(x + s * 14, 330, 23, BLUE, TINT, BLUE)
        p.link([(x - 14, 343), (x - 14, 353), (x + 14, 353), (x + 14, 343)], MID, 1.7)
        p.link([(x, 353), (x, 374)], MID, 1.7)
    for x in (69, 241):
        p.link([(x, 374), (x + 86, 374)], MID, 2)
        p.link([(x + 43, 374), (x + 43, 403)], MID, 2)
        p.hash(x + 43, 400, 26, BLUE, TINT, BLUE)
    p.link([(112, 414), (112, 431), (284, 431), (284, 414)], BLUE, 2)
    p.arrow(198, 431, 198, 453)
    p.panel(46, 456, 304, 65, TINT, BLUE)
    p.fingerprint(115, 488, 8, 12)
    p.txt(249, 488, "Super root R8", 20, "s", BLUE)

    # The outgoing quorum finalizes the block carrying the new checkpoint.
    p.txt(593, 198, "Epoch 7 quorum", 20, "s", SUB)
    for i, t in enumerate("ABCD"):
        x = 500 + 62 * i
        p.actor(x, 248, t, MID if t == "C" else BLUE, 21)
        if t != "C":
            p.check(x + 14, 263, 9)
            p.link([(x, 270), (x, 286)], SLATE, 1.7)
    p.link([(500, 286), (686, 286)], SLATE, 2)
    p.arrow(593, 286, 593, 311, SLATE, 2.3)
    p.panel(450, 327, 313, 194, PALE, SOFT)
    p.panel(442, 320, 313, 194, WHITE, SOFT)
    p.panel(434, 313, 313, 194, WHITE, SLATE, 5, 2)
    p.panel(435, 314, 311, 56, PALE)
    p.cube(472, 342, 15)
    p.txt(610, 342, "Boundary header", 22)
    p.txt(455, 396, "Next epoch", 19, "r", SUB, 155, "left")
    p.txt(719, 396, "8", 21, "b", INK, None, "right")
    p.txt(455, 438, "Root", 19, "r", SUB, 100, "left")
    p.fingerprint(624, 438, 8, 10)
    p.txt(719, 438, "R8", 21, "b", BLUE, None, "right")
    p.txt(455, 481, "Validators", 19, "r", SUB, 148, "left")
    p.txt(719, 481, "4", 21, "b", INK, None, "right")
    p.link([(350, 488), (390, 488), (390, 438), (430, 438)], BLUE, 2.6, True)

    # Authentication flows from the already trusted checkpoint to its successor.
    for y, epoch in ((199, 7), (412, 8)):
        p.panel(859, y, 282, 111, TINT if epoch == 8 else PALE, BLUE if epoch == 8 else SOFT)
        p.txt(
            1000,
            y + 24,
            "Trusted checkpoint" if epoch == 7 else "New checkpoint",
            19,
            "s",
            BLUE if epoch == 8 else SLATE,
        )
        p.fingerprint(926, y + 73, epoch, 12)
        p.txt(1053, y + 61, f"Epoch {epoch} · R{epoch}", 19, "s")
        p.txt(1053, y + 88, "4 validators", 17, "r", SUB)
    p.arrow(1000, 311, 1000, 335, SLATE, 2.2)
    p.link([(748, 363), (843, 363)], BLUE, 2.6, True)
    p.panel(847, 338, 306, 49, MINT, r=4)
    p.check(873, 362, 14)
    p.txt(1014, 362, "Verify with R7", 21, "s", GREEN)
    p.arrow(1000, 388, 1000, 410, BLUE, 2.5)

    p.panel(32, 555, 1136, 80, TINT, r=2)
    p.txt(56, 594, "One certified header per epoch change", 22, "s", INK, 439, "left")
    for i, text in enumerate(("R7", "R8", "R9")):
        x = 581 + 259 * i
        p.box(x, 595, 67, 43, text, BLUE, WHITE, 22, "b")
        if i < 2:
            p.arrow(x + 34, 595, x + 104, 595, BLUE, 2)
            p.cube(x + 130, 595, 16)
            p.arrow(x + 156, 595, x + 222, 595, BLUE, 2)
    return p.publish(stem, ALT)
