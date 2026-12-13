#import "style.typ": *
#show: setup
#block(width:588pt,height:354pt)[
  #label(0,0,"Where the expected result comes from",sz:14,c:ink,b:true)
  #seg(0,29,588,29,c:ink)
  #for (x,s) in ((6,"System under test"),(148,"What varies"),(345,"Independent check")){
    label(x,40,s,sz:9.5,c:muted,b:true)
  }
  #for (i,row) in (
    ("Tip algebra","Votes on rival branches","Recompute support from paths"),
    ("Three-replica World","Crashes and reordered work","Replay the durable prefix"),
    ("Live voter","Where journal sync pauses","Inspect reports and packets"),
    ("Twins + Marshal","Split identity and restart","Compare each index and digest"),
  ).enumerate(){
    let y=59+i*28
    seg(0,y,588,y,c:gridline)
    label(6,y+9,row.at(0),sz:9.5,b:true,c:ink)
    label(148,y+9,row.at(1),sz:9.5)
    label(345,y+9,row.at(2),sz:9.5,c:blue)
  }
  #seg(0,171,588,171,c:ink)
  #label(0,187,"A restart inside the first delivery sweep",sz:11.5,c:ink,b:true)
  #label(0,208,"Five honest validators and two engines sharing a sixth signing identity.",sz:9.5,c:muted)
  #label(0,236,"Expected order",sz:9.5,b:true)
  #tag(130,229,123,"1  Payment",c:green,bg:mint)
  #tag(259,229,123,"2  Ordinary",c:green,bg:mint)
  #tag(388,229,123,"3  Next sweep",c:green,bg:mint)
  #label(0,269,"Before crash",sz:9.5,b:true)
  #tag(130,262,123,"1  Ack stored",c:green,bg:mint)
  #tag(259,262,123,"2  Delivered")
  #seg(387,273,409,273,c:red,t:1.25)
  #label(417,269,"Crash before ack 2",c:red,sz:9.5,b:true)
  #label(0,302,"After restart",sz:9.5,b:true)
  #mid(130,295,123,23,"Already durable",sz:9,c:muted)
  #tag(259,295,123,"2  Replay")
  #tag(388,295,123,"3  New output")
  #label(0,337,"The test also crashes before ack 1. In that case, delivery resumes at index 1.",sz:9.5,c:muted)
]
