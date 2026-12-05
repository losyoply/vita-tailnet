//! Read-only underlay state classification. Never grant native access.
#[derive(Debug,PartialEq,Eq)]
pub enum State { Ready, Offline, Unknown }
pub fn classify(rc:i32,state:i32)->State{
    if rc<0{return State::Unknown}
    match state{3=>State::Ready,0..=2=>State::Offline,_=>State::Unknown}
}
#[cfg(test)]
#[test]
fn classify_only_documented_states(){
    for n in 0..=2{assert_eq!(classify(0,n),State::Offline)}
    assert_eq!(classify(0,3),State::Ready);
    for n in [-1,4,i32::MAX]{assert_eq!(classify(0,n),State::Unknown)}
    for n in 0..=3{assert_eq!(classify(-1,n),State::Unknown)}
}
