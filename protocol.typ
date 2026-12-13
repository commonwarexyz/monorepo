#import "style.typ": *
#show: setup
#block(width:588pt,height:224pt)[
  #label(0,0,"A vote can carry a block the leader missed",sz:14,c:ink,b:true)
  #label(0,25,"Two ordinary chains, six validators, one tolerated fault. Five votes form an L-QC.",sz:9.5,c:muted)
  #label(0,55,"Producer chains",c:ink,b:true)
  #label(215,55,"Votes for the same leader",c:ink,b:true)
  #label(476,55,"Marshal order",c:ink,b:true)
  #frame(0,76,181,98)
  #for (i,name) in ("A","B").enumerate(){
    let y=88+i*41
    label(9,y+8,"Chain "+name,sz:9)
    tag(65,y,39,name+"1",c:ink,bg:paper)
  }
  #arr(104,99.5,130,99.5)
  #tag(131,88,39,"A2")
  #frame(215,76,221,98)
  #for j in range(6){
    let x=289+j*23
    mid(x,85,20,12,str(j+1),sz:9,c:muted)
    for i in range(2) {
      let active=j < 5
      let c=if active {if i==0 {ink}else{blue}}else{edge}
      frame(x+2,106+i*30,16,16,fill:if active {c}else{paper},stroke:c,r:1.3)
      if active {mid(x+2,106+i*30,16,16,"+",sz:11,c:paper,b:true)}
    }
  }
  #label(226,87,"Voter",sz:9,c:muted)
  #label(226,110,"A1 + B1",sz:9.5,c:ink,b:true)
  #label(226,140,"A2",sz:9.5,c:blue,b:true)
  #arr(182,125,214,125)
  #arr(437,125,465,125,c:green)
  #for (i,s) in ("A1","B1","A2").enumerate(){
    let y=77+i*36
    label(477,y+7,"#"+str(i+1),c:muted,sz:10)
    tag(501,y,86,s,c:green,bg:mint)
  }
  #label(0,190,"The leader proposes A1 and B1. All five voters also endorse A2 as an extension.",sz:9.5)
  #label(0,207,"Once the proof, paths and bodies are durable, Marshal delivers A1, B1, then A2.",sz:9.5)
]
