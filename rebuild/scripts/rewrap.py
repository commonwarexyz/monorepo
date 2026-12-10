import sys,textwrap
# rewrap.py FILE 'first line stripped' : rewrap the doc/comment paragraph starting there to 80 cols
p,first=sys.argv[1],sys.argv[2]
lines=open(p).read().split('\n')
idx=[k for k,l in enumerate(lines) if l.strip()==first]
assert len(idx)==1, idx
i=idx[0]
l=lines[i]; ind=l[:len(l)-len(l.lstrip())]; mark=l.strip().split(' ')[0]
j=i
while j<len(lines) and lines[j].strip().startswith(mark+' ') : j+=1
text=' '.join(x.strip()[len(mark)+1:] for x in lines[i:j])
w=textwrap.wrap(text, width=80-len(ind)-len(mark)-1, break_long_words=False, break_on_hyphens=False)
lines[i:j]=[ind+mark+' '+x for x in w]
open(p,'w').write('\n'.join(lines))
