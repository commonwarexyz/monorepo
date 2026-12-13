#import "style.typ": *
#show: setup
#block(width:588pt,height:334pt)[
  #label(0,0,"One validator, one owner of protocol state",sz:14,c:ink,b:true)
  #label(0,25,"The voter drives the core and executes the work it returns.",c:muted)
  #frame(0,53,194,139)
  #label(11,65,"CoreState",c:ink,b:true,sz:11)
  #label(144,66,"weight",c:muted,sz:9)
  #for (i,lane) in (("Journal ack",8),("Local result",8),("Timer",4),("Resolver",4),("Peer input",2)).enumerate(){
    let y=89+i*19
    label(11,y,lane.at(0),sz:9.5)
    for j in range(lane.at(1)){
      frame(104+j*8,y+1,6,7,fill:blue,stroke:blue,r:1,sw:0)
    }
    label(175,y,str(lane.at(1)),sz:9.5,b:true,c:ink)
  }
  #arr(194,122,219,122)
  #frame(220,53,147,139,fill:sky,stroke:blue)
  #mid(220,62,147,16,"Machine",sz:11,c:blue,b:true)
  #mid(220,87,147,15,"Apply one input",sz:9.5)
  #mid(220,107,147,15,"Update state",sz:9.5)
  #mid(220,127,147,15,"Issue capabilities",sz:9.5)
  #seg(234,153,353,153,c:rgb("#c3ccff"))
  #mid(220,161,147,20,"Synchronous",sz:9.5,c:blue,b:true)
  #arr(367,122,392,122)
  #frame(393,53,195,139)
  #label(405,65,"Voter dispatch",c:ink,b:true,sz:11)
  #for (i,s) in ("Journal + checkpoints","Signing + verification","Per-chain DA work","Application + resolver","Egress + reports").enumerate(){
    label(405,89+i*19,s,sz:9.5)
  }
  #seg(490,192,490,214,c:blue,t:1.25)
  #seg(490,214,97,214,c:blue,t:1.25)
  #arr(97,214,97,193)
  #frame(164,203,259,21,fill:paper,stroke:paper,sw:0)
  #mid(164,203,259,21,"Completions return as typed inputs",c:blue,sz:9.5)
  #seg(0,236,588,236,c:ink)
  #label(0,250,"When can a locally signed block leave the validator?",sz:10.5,c:ink,b:true)
  #tag(0,275,125,"Sign privately")
  #arr(125,286.5,145,286.5)
  #tag(146,275,114,"Stage event")
  #arr(260,286.5,280,286.5)
  #tag(281,275,134,"Covering sync ack",c:green,bg:mint)
  #arr(415,286.5,435,286.5,c:green)
  #tag(436,275,152,"Send + full report",c:green,bg:mint)
  #label(0,315,"Self-admission can run ahead of sync. The journal gates external exposure.",sz:9.5,c:muted)
]
