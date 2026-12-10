import subprocess,sys,time,pathlib,os
slug,model,*opts=sys.argv[1:]
base=pathlib.Path('/tmp/port2-astra-loom/log-x1')
env=dict(os.environ,**{o:'1' for o in opts})
exe=base/('controlled-bin' if opts else 'candidate-bin')
full='iouring::sched::idle::loom_tests::test_'+model
with (base/(slug+'.out')).open('w') as f:
    start=time.monotonic()
    p=subprocess.run(['taskset','-c','20-31','nice','-n','10',str(exe),'--exact',full,'--nocapture'],env=env,stdout=f,stderr=subprocess.STDOUT)
    elapsed=time.monotonic()-start
out=(base/(slug+'.out')).read_text()
report='return=%d elapsed=%.3f model=%s flags=%s\n'%(p.returncode,elapsed,full,opts)
(base/(slug+'.time')).write_text(report)
print(report,end='')
lines=out.splitlines()
print('\n'.join(line for line in lines if 'running 1 test' in line or 'test result:' in line or 'Park::Run entered' in line or 'deadlock' in line)[:1800])
if 'running 1 test' not in out: sys.exit(90)
