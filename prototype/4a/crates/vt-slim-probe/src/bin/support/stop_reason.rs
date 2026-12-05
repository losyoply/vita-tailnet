//! Diagnostic only. This is not an authorization token.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u32)]
pub enum Reason{Requested=1,RelayChanged=2,Fault=3,TestLimit=4}
pub fn choose(requested:bool,relay_changed:bool,expired:bool)->Option<Reason>{
 if requested{Some(Reason::Requested)}
 else if relay_changed{Some(Reason::RelayChanged)}
 else if expired{Some(Reason::TestLimit)}
 else{None}
}
pub fn completed(reason:Option<Reason>,clean:bool)->Reason{
 if clean{reason.unwrap_or(Reason::Fault)}else{Reason::Fault}
}
// Explicit disconnect may abandon old application packets. It is NOT
// authorization to reuse the native driver; kernel discard proof still
// requires full independent retirement. Planned relay changes retain drain.
#[cfg(feature="bg-rebase-preview")]
pub fn discard_requested(reason:Option<Reason>,explicit:bool)->bool{
 explicit&&reason==Some(Reason::Requested)
}
#[cfg(test)]
mod tests{
 use super::*;
 #[test]fn priority_and_failed_cleanup(){
  for r in [false,true]{for m in [false,true]{for t in [false,true]{
   let s=choose(r,m,t);
   assert_eq!(s,if r{Some(Reason::Requested)}else if m{Some(Reason::RelayChanged)}else if t{Some(Reason::TestLimit)}else{None});
   assert_eq!(completed(s,false),Reason::Fault);
  }}}
  assert_eq!(completed(Some(Reason::RelayChanged),true),Reason::RelayChanged);
 assert_eq!(completed(None,true),Reason::Fault);
 }
 #[cfg(feature="bg-rebase-preview")]
 #[test]fn discard_only_explicit_requested(){
  for reason in [None,Some(Reason::Requested),Some(Reason::RelayChanged),Some(Reason::Fault),Some(Reason::TestLimit)]{
   for explicit in [false,true]{
    assert_eq!(discard_requested(reason,explicit),explicit&&reason==Some(Reason::Requested));
   }
  }
 }
}
