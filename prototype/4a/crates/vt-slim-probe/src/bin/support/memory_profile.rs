//! Requested Rust allocator bytes, not physical RAM or libc/kernel use.
//! No heap allocation, logging, or lock acquisition inside allocator hooks.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

struct Meter;
static LIVE:AtomicUsize=AtomicUsize::new(0);
static PEAK:AtomicUsize=AtomicUsize::new(0);
static WINDOW:AtomicUsize=AtomicUsize::new(0);
static CALLS:AtomicUsize=AtomicUsize::new(0);
static FAULTS:AtomicUsize=AtomicUsize::new(0);

fn add(n:usize){
    CALLS.fetch_add(1,Relaxed);
    let now=LIVE.fetch_add(n,Relaxed).wrapping_add(n);
    PEAK.fetch_max(now,Relaxed);
    WINDOW.fetch_max(now,Relaxed);
}
fn sub(n:usize){
    if LIVE.fetch_sub(n,Relaxed)<n {FAULTS.fetch_add(1,Relaxed);}
}
unsafe impl GlobalAlloc for Meter{
    unsafe fn alloc(&self,l:Layout)->*mut u8{
        let p=unsafe{System.alloc(l)};
        if !p.is_null(){add(l.size())}else{FAULTS.fetch_add(1,Relaxed);}
        p
    }
    unsafe fn alloc_zeroed(&self,l:Layout)->*mut u8{
        let p=unsafe{System.alloc_zeroed(l)};
        if !p.is_null(){add(l.size())}else{FAULTS.fetch_add(1,Relaxed);}
        p
    }
    unsafe fn dealloc(&self,p:*mut u8,l:Layout){
        sub(l.size());unsafe{System.dealloc(p,l)}
    }
    unsafe fn realloc(&self,p:*mut u8,l:Layout,n:usize)->*mut u8{
        let q=unsafe{System.realloc(p,l,n)};
        if q.is_null(){FAULTS.fetch_add(1,Relaxed);}
        else if n>=l.size(){add(n-l.size());}
        else{CALLS.fetch_add(1,Relaxed);sub(l.size()-n);}
        q
    }
}
#[global_allocator]
static ALLOC:Meter=Meter;

#[derive(Debug,Clone,Copy)]
pub struct Snapshot{
    pub live:usize,pub peak:usize,pub window:usize,pub calls:usize,pub faults:usize,
}
/// Window is best-effort under concurrent allocation at a milestone;
/// global peak remains monotonic. No claims about malloc overhead,
/// internal realloc copies, OS stacks or non-Rust allocations.
pub fn mark()->Snapshot{
    let previous=WINDOW.swap(0,Relaxed);
    let live=LIVE.load(Relaxed);
    WINDOW.fetch_max(live,Relaxed);
    Snapshot{live,peak:PEAK.load(Relaxed),window:previous.max(live),
        calls:CALLS.load(Relaxed),faults:FAULTS.load(Relaxed)}
}

#[cfg(test)]
#[test]
fn meter_counts_system_layouts(){
    // Test isolated allocations through a dedicated direct System
    // wrapper; the test harness itself can allocate concurrently.
    let before=mark();
    let l=Layout::from_size_align(131072,64).unwrap();
    unsafe{
        let p=ALLOC.alloc_zeroed(l);assert!(!p.is_null());
        assert_eq!((p as usize)%64,0);assert_eq!(*p,0);
        let during=mark();assert!(during.peak>=131072);
        let q=ALLOC.realloc(p,l,262144);assert!(!q.is_null());
        let expanded=mark();assert!(expanded.peak>=262144);
        ALLOC.dealloc(q,Layout::from_size_align(262144,64).unwrap());
    }
    let after=mark();
    assert!(after.calls>=before.calls+2);
    assert_eq!(after.faults,before.faults);
}
