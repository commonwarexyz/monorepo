#let ink=rgb("#111111")
#let body=rgb("#333333")
#let muted=rgb("#666666")
#let edge=rgb("#d6d6d6")
#let gridline=rgb("#e6e6e6")
#let panel=rgb("#fafafa")
#let blue=rgb("#2424d4")
#let sky=rgb("#f4f4ff")
#let green=rgb("#0e8f3e")
#let mint=rgb("#e9f5ec")
#let red=rgb("#d9251c")
#let paper=rgb("#ffffff")
#let setup(doc)={
  set page(width:620pt,height:auto,margin:16pt,fill:paper)
  set text(font:"DejaVu Sans Mono",size:10pt,fill:body)
  set par(leading: 3pt)
  doc
}
#let put(x,y,el)=place(top+left,dx:x*1pt,dy:y*1pt,el)
#let label(x,y,s,sz:10,c:body,b:false)=put(x,y,text(size:sz*1pt,fill:c,weight:if b {"bold"}else{"regular"},s))
#let mid(x,y,w,h,s,sz:10,c:body,b:false)=put(x,y,block(width:w*1pt,height:h*1pt,align(center+horizon,text(size:sz*1pt,fill:c,weight:if b {"bold"}else{"regular"},s))))
#let frame(x,y,w,h,fill:panel,stroke:edge,r:3,sw:0.8)=put(x,y,rect(width:w*1pt,height:h*1pt,fill:fill,stroke:sw*1pt+stroke,radius:r*1pt))
#let seg(x,y,u,v,c:edge,t:0.9)=put(0,0,line(start:(x*1pt,y*1pt),end:(u*1pt,v*1pt),stroke:t*1pt+c))
#let arr(x,y,u,v,c:blue)={
  seg(x,y,u,v,c:c,t:1.25)
  if u==x {
    let d=if v>y { 1 }else{ -1 }
    for m in (-1,1){seg(u,v,u+m*3.2,v - d*4.3,c:c,t:1.25)}
  }else{
    let d=if u>x { 1 }else{ -1 }
    for m in (-1,1){seg(u,v,u - d*4.3,v+m*3.2,c:c,t:1.25)}
  }
}
#let tag(x,y,w,s,c:blue,bg:sky)={
  frame(x,y,w,23,fill:bg,stroke:c,sw:0.75)
  mid(x,y,w,23,s,sz:9.5,c:c,b:true)
}
