"""One signed handshake followed by a fresh key chain in each direction."""

from protocol_art import (
    Card,
    INK,
    BLUE,
    SUB,
    TINT,
    SLATE,
    DARK,
    WHITE,
    PALE,
    SOFT,
    VOID,
    MID,
    LINE,
    GREEN,
    RED,
    ROSE,
    MINT,
)

STEM = "06-stream/wots-c-stream"
TITLE = "WOTS+C  /  Authenticated streams"
ALT = (
    "The dialer and listener authenticate D0 and L0 with identity signatures over handshake offers. "
    "D0 signs the completed transcript and D1 in the ACK. The dialer’s first data record uses D1. "
    "In a single signed record, the messages cat and fish are bound to the next public key D2. "
    "The second record uses D2 for owl and D3. The reverse direction independently uses L0 and then L1. "
    "Each record is bound to its session and direction. After verifying the first record and checking "
    "the whole body, the listener expects D2. A replay of the D1 record fails and closes that receiving half. "
    "Messages travel in cleartext. A W256Balanced chained signature is 288 bytes per record."
)


def draw(stem=STEM):
    p = Card(TITLE, "W256Balanced", "288 B chained signature per record", True)
    p.heading(32, 141, 1, "Authenticate both peers", 405)
    p.heading(506, 141, 2, "Sign each record and the next key", 646)
    p.rect(471, 124, 1, 396, LINE)

    # The laptop dials a listener. Identity signatures authenticate the offers.
    def laptop(x, y):
        p.panel(x - 35, y - 22, 70, 45, WHITE, BLUE, 4, 2.4)
        p.panel(x - 30, y - 17, 60, 35, TINT, r=1)
        p.key(x, y, BLUE, 1)
        p.path(f"M{x - 44} {y + 24} h88 l-6 6 h-76 Z", BLUE, 1.6, BLUE)
        p.panel(x - 10, y + 24, 20, 2, WHITE, r=1)

    def server(x, y):
        for i in (-1, 0, 1):
            j = y + 20 * i
            p.panel(x - 35, j - 8, 70, 16, PALE, SLATE, 3, 2)
            p.disk(x - 25, j, 3, SLATE)
            p.link([(x + 3, j), (x + 26, j)], SLATE, 2)

    a, b = 87, 409
    laptop(a, 207)
    server(b, 208)
    p.txt(a, 261, "Dialer", 20, "s", BLUE)
    p.txt(b, 261, "Listener", 20, "s", SLATE)
    for x in (a, b):
        p.link([(x, 283), (x, 515)], SOFT, 1.8)
    for txt, y, start, end, c, key in [
        ("SYN", 318, a, b, BLUE, "D0"),
        ("SYN-ACK", 399, b, a, SLATE, "L0"),
    ]:
        p.txt(185, y - 24, txt, 18, "b", INK)
        p.sig(266, y - 24, c, 0.68)
        p.key(313, y - 24, c, 0.65)
        p.txt(346, y - 24, key, 18, "b", c)
        p.arrow(start, y, end, y, c, 2.4)
        p.disk(start, y, 4, c)
    p.txt(119, 455, "ACK", 18, "b")
    p.box(175, 455, 44, 31, "D0", BLUE, WHITE, 18, "b")
    p.txt(231, 455, "signs", 17, "s", SUB)
    p.txt(331, 455, "transcript + D1", 17, "s", BLUE)
    p.arrow(a, 482, b, 482, BLUE, 2.4)
    p.disk(a, 482, 4, BLUE)
    p.sig(159, 510, SLATE, 0.66)
    p.txt(269, 510, "Identity signature", 17, "s", SUB)

    # Each key authenticates a complete record and its successor in the same direction.
    def one_key(x, y, t, c):
        p.panel(x - 39, y - 23, 78, 46, c, r=4)
        p.key(x - 16, y, WHITE, 0.64)
        p.txt(x + 15, y, t, 19, "b", WHITE)

    def packed(x, y, msgs, c):
        w = 148 if len(msgs) > 1 else 100
        p.panel(x - w / 2, y - 25, w, 50, WHITE, c, 4, 2)
        for j, msg in enumerate(msgs):
            if j:
                p.rect(x - 0.75, y - 25, 1.5, 50, c)
            p.txt(x - w / 2 + (j + 0.5) * w / len(msgs), y, msg, 20, "b", INK)
        p.check(x + w / 2 - 4, y + 20, 11, c)

    for title, y, c, seq, messages in [
        ("Dialer → listener", 251, BLUE, ["D1", "D2", "D3"], [["cat", "fish"], ["owl"]]),
        ("Listener → dialer", 427, SLATE, ["L0", "L1", "L2"], [["ok"], ["yes"]]),
    ]:
        p.txt(510, y - 56, title, 20, "s", c, None, "left")
        for x, t in zip((555, 849, 1120), seq):
            one_key(x, y, t, c)
        for x, u, vs in zip((555, 849), (849, 1120), messages):
            middle = (x + u) / 2
            half = 74 if len(vs) > 1 else 50
            p.arrow(x + 39, y, middle - half - 3, y, c, 2.1)
            packed(middle, y, vs, c)
            p.arrow(middle + half + 1, y, u - 42, y, c, 2.1)
    p.link([(628, 292), (628, 301), (776, 301), (776, 292)], MID, 1.7)
    p.txt(702, 322, "2 messages · 1 signature", 17, "s", SUB)
    p.link([(506, 345), (1168, 345)], LINE, 1.2)
    p.txt(836, 499, "Separate keys per session and direction", 18, "s", SUB)

    # Receiving the first packet twice fails because the expected key advanced.
    p.panel(32, 549, 1136, 86, TINT, r=2)
    p.check(69, 592, 16, GREEN)
    p.txt(190, 592, "Verify with D1", 20)
    p.arrow(286, 592, 345, 592)
    p.txt(447, 592, "Expect D2", 21, "s", BLUE)
    p.rect(571, 564, 1, 56, "#c7cde7")
    p.cross(610, 592, 15)
    p.txt(737, 592, "Replay under D1", 20, "s", INK)
    p.rect(874, 564, 1, 56, "#c7cde7")
    p.path("M916 589 v-9 a10 10 0 0 1 20 0", DARK, 3)
    p.panel(904, 588, 26, 21, DARK, r=3)
    p.disk(917, 598, 2.6, WHITE)
    p.txt(1049, 592, "Cleartext data", 21)
    return p.publish(stem, ALT)
