//! Local device-picker preferences. Never a source of network permissions.
//! A saved empty selection is distinct from first launch. Only current
//! catalogue identities can appear in the applied selection.
use crate::{ControlError,native_session::{NetworkPlan,PeerSelection,MAX_NETWORK_PEERS},native_policy::PolicyError};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeSet,path::Path,io::ErrorKind};

const FILE:&str="peer-selection-v1.json";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved{
    version:u8,
    local:[u8;32],
    peers:Vec<[u8;32]>,
}
fn invalid()->ControlError{ControlError::MapDecode("PEER_PREFERENCES_INVALID".into())}

/// None means first use or a different local node identity. An unreadable
/// or malformed file is an error, not permission to select every peer.
pub fn decode(bytes:&[u8],plan:&NetworkPlan)->Result<Option<PeerSelection>,ControlError>{
    if bytes.len()>8192{return Err(invalid())}
    let saved:Saved=serde_json::from_slice(bytes)?;
    if saved.version!=1||saved.local==[0;32]||saved.peers.len()>MAX_NETWORK_PEERS{return Err(invalid())}
    let mut seen=BTreeSet::new();
    for key in &saved.peers{
        if *key==[0;32]||*key==saved.local||!seen.insert(*key){return Err(invalid())}
    }
    if saved.local!=plan.own_key{return Ok(None)}
    let mut selection=PeerSelection::default();
    for key in saved.peers{
        if plan.peers.iter().any(|p|p.grant.key()==key){
            selection.set(plan,key,true).map_err(|_|invalid())?;
        }
    }
    Ok(Some(selection))
}
pub fn encode(selection:&PeerSelection,plan:&NetworkPlan)->Result<Vec<u8>,ControlError>{
    let peers=plan.peers.iter().filter(|p|selection.contains(&p.grant.key())).map(|p|p.grant.key()).collect();
    Ok(serde_json::to_vec(&Saved{version:1,local:plan.own_key,peers})?)
}
pub fn load(dir:&Path,plan:&NetworkPlan)->Result<Option<PeerSelection>,ControlError>{
    match vita_fs::read(&dir.join(FILE)){
        Ok(b)=>decode(&b,plan),
        Err(e) if e.kind()==ErrorKind::NotFound=>Ok(None),
        Err(e)=>Err(e.into()),
    }
}
pub fn save(dir:&Path,selection:&PeerSelection,plan:&NetworkPlan)->Result<(),ControlError>{
    crate::atomic_write(&dir.join(FILE),&encode(selection,plan)?)
}

/// UI draft is always available, independent of catalogue size. Editing
/// doesn't change the live selection until Apply is explicitly confirmed.
#[derive(Clone,Debug)]
pub struct Picker{
    applied:PeerSelection,
    draft:Option<PeerSelection>,
}
impl Picker{
    pub fn new(plan:&NetworkPlan,saved:Option<PeerSelection>)->Self{
        let mut applied=saved.unwrap_or_else(||PeerSelection::initial(plan));
        applied.reconcile(plan);Self{applied,draft:None}
    }
    pub fn applied(&self)->&PeerSelection{&self.applied}
    pub fn editing(&self)->Option<&PeerSelection>{self.draft.as_ref()}
    pub fn open(&mut self){if self.draft.is_none(){self.draft=Some(self.applied.clone());}}
    pub fn cancel(&mut self){self.draft=None}
    pub fn update(&mut self,plan:&NetworkPlan){
        self.applied.reconcile(plan);
        if let Some(d)=self.draft.as_mut(){d.reconcile(plan);}
    }
    pub fn toggle(&mut self,plan:&NetworkPlan,key:[u8;32])->Result<(),PolicyError>{
        self.update(plan);
        let draft=self.draft.as_mut().ok_or(PolicyError::Offline)?;
        draft.set(plan,key,!draft.contains(&key))
    }
    /// Caller retires the old data path before installing the projection.
    /// Changes are persisted only when the caller commits the applied state.
    pub fn apply(&mut self,plan:&NetworkPlan)->Result<NetworkPlan,PolicyError>{
        self.update(plan);
        self.applied=self.draft.take().ok_or(PolicyError::Offline)?;
        Ok(self.applied.project(plan))
    }
}

/// Five visible rows per page. Button bits use logical confirm/back
/// rather than physical O/X, which the Vita platform maps separately.
pub const PICKER_ROWS:usize=5;
pub const CONFIRM:u32=1;
pub const BACK:u32=2;
pub const UP:u32=4;
pub const DOWN:u32=8;
pub const PREV:u32=16;
pub const NEXT:u32=32;
pub const APPLY:u32=64;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PickerAction{None,Redraw,Cancel,Apply,Capacity}
pub struct PickerScreen{
    pub picker:Picker,
    cursor:usize,
    held:u32,
    focus:Option<[u8;32]>,
}
/// Layout shared with the native picker panel. No pointers or strings
/// with unbounded lengths cross this rendering boundary.
#[repr(C)]
#[derive(Clone,Copy,Debug,Default)]
pub struct PickerRow{
    pub name:[u8;32],
    pub ip:[u8;16],
    pub selected:u32,
}
#[repr(C)]
#[derive(Clone,Copy,Debug,Default)]
pub struct PickerView{
    pub count:u32,pub page:u32,pub pages:u32,pub visible:u32,pub selected:u32,
    pub cursor:u32,pub confirm_circle:u32,pub full:u32,
    pub rows:[PickerRow;PICKER_ROWS],
}
fn ascii_field<const N:usize>(s:&str)->[u8;N]{
    let mut b=[0;N];
    for (out,c) in b[..N-1].iter_mut().zip(s.chars()){
        *out=if c.is_ascii_graphic()||c==' '{c as u8}else{b'?'};
    }
    b
}
impl PickerScreen{
    pub fn new(plan:&NetworkPlan,saved:Option<PeerSelection>,held:u32)->Self{
        let mut picker=Picker::new(plan,saved);picker.open();
        Self{picker,cursor:0,held,focus:plan.peers.first().map(|p|p.grant.key())}
    }
    pub fn page(&self)->usize{self.cursor/PICKER_ROWS}
    pub fn row(&self)->usize{self.cursor%PICKER_ROWS}
    pub fn view(&mut self,plan:&NetworkPlan,circle:bool,mut label:impl FnMut([u8;32])->Option<String>)->PickerView{
        self.update(plan);
        let selected=self.picker.editing().unwrap_or(self.picker.applied());
        let page=self.page();
        let mut v=PickerView{
            page:page as u32,pages:plan.peers.len().div_ceil(PICKER_ROWS).max(1) as u32,
            visible:plan.peers.len() as u32,selected:selected.len() as u32,
            cursor:self.row() as u32,confirm_circle:u32::from(circle),
            full:u32::from(selected.len()==MAX_NETWORK_PEERS),..Default::default()
        };
        for (i,p) in plan.peers.iter().skip(page*PICKER_ROWS).take(PICKER_ROWS).enumerate(){
            let key=p.grant.key();
            let ip=p.grant.peer().to_string();
            let name=label(key).filter(|s|!s.trim().is_empty()).unwrap_or_else(||ip.clone());
            v.rows[i]=PickerRow{name:ascii_field(&name),ip:ascii_field(&ip),selected:u32::from(selected.contains(&key))};
            v.count+=1;
        }
        v
    }
    pub fn update(&mut self,plan:&NetworkPlan){
        self.picker.update(plan);
        self.cursor=self.focus.and_then(|k|plan.peers.iter().position(|p|p.grant.key()==k))
            .unwrap_or(self.cursor.min(plan.peers.len().saturating_sub(1)));
        self.focus=plan.peers.get(self.cursor).map(|p|p.grant.key());
    }
    /// Apply is a request, not a commit. The runtime must save the
    /// selection and retire the old connection before installing it.
    pub fn buttons(&mut self,plan:&NetworkPlan,held:u32)->Result<PickerAction,PolicyError>{
        self.update(plan);
        let edge=held&!self.held;self.held=held;
        if edge&BACK!=0{self.picker.cancel();return Ok(PickerAction::Cancel)}
        if edge&APPLY!=0{return Ok(PickerAction::Apply)}
        let last=plan.peers.len().saturating_sub(1);
        let old=self.cursor;
        if edge&UP!=0{self.cursor=self.cursor.saturating_sub(1)}
        else if edge&DOWN!=0{self.cursor=(self.cursor+1).min(last)}
        else if edge&PREV!=0{self.cursor=self.cursor.saturating_sub(PICKER_ROWS)}
        else if edge&NEXT!=0{self.cursor=(self.cursor+PICKER_ROWS).min(last)}
        self.focus=plan.peers.get(self.cursor).map(|p|p.grant.key());
        if edge&CONFIRM!=0{
            if let Some(key)=self.focus{
                match self.picker.toggle(plan,key){
                    Ok(())=>return Ok(PickerAction::Redraw),
                    Err(PolicyError::Capacity)=>return Ok(PickerAction::Capacity),
                    Err(e)=>return Err(e),
                }
            }
        }
        Ok(if self.cursor!=old{PickerAction::Redraw}else{PickerAction::None})
    }
}
