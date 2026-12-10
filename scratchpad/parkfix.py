import re, sys
p = sys.argv[1]
s = open(p).read()
pat = re.compile(r'(        // The global queue has work, so the worker runs again instead of\n(?:        //[^\n]*\n)*?)(        if !queues\.global\(\)\.is_empty\(\) \{\n            if !self\.withdraw\(\) && last \{\n                )idle\.kick_if\(\|\| queues\.has_work\(1\)\);\n')
base_comment = """        // The global queue has work, so the worker runs again instead of
        // waiting. This look stops before the run queues, so it does not cover
        // a backlog whose kick the returned count suppressed. The last count is
        // handed on as a last return does, after the withdrawal so the wake
        // cannot claim this worker. The handoff is not gated on remaining work:
        // this worker can run callbacks before it takes the global runnable,
        // and they may wait for that runnable. A claim's count stays held until
        // the worker returns it before any user code.
"""
m = pat.search(s)
if not m:
    sys.exit(p + ': park gate not found')
s = s[:m.start()] + base_comment + m.group(2) + 'idle.kick();\n' + s[m.end():]
open(p, 'w').write(s)
