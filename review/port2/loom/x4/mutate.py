from pathlib import Path
import sys

path = Path('runtime/src/iouring/sched/queue.rs')
source = path.read_text()
mutation = sys.argv[1]

def replace_once(old, new):
    global source
    assert source.count(old) == 1, old
    source = source.replace(old, new)

if mutation == 'unchecked-marked-pop':
    replace_once(
        'if gap == 0 && tail.wrapping_sub(position) == 1 && word & MARKED == 0 {',
        'if gap == 0 && tail.wrapping_sub(position) == 1 {',
    )
elif mutation == 'reject-push-during-claim':
    gap_check = '            if gap != 0 {\n                return Push::Claimed(value);\n            }\n\n'
    replace_once(gap_check, '')
    room_check = '            if tail.wrapping_sub(steal(real, gap)) < CAPACITY as u32 {'
    replace_once(room_check, gap_check + room_check)
elif mutation == 'nonwrapping-lone-check':
    replace_once(
        'if gap != 0 || (word as u32).wrapping_sub(real as u32) != 1 || word & MARKED == 0 {',
        'if gap != 0 || (word as u32).saturating_sub(real as u32) != 1 || word & MARKED == 0 {',
    )
else:
    raise ValueError(mutation)

path.write_text(source)
