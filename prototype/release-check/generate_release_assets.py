"""Original, deterministic Vita Tailnet assets. No upstream sample art.

The launcher only needs an open mount handle on dummy.dat; no contents
are interpreted. Icon is a 128x128 indexed PNG (Vita bubble icon format).
"""
from pathlib import Path
import struct
import zlib

def icon():
    w = h = 128
    palette = bytes((17,23,30, 32,43,53, 77,210,161, 234,244,240))
    pixels = bytearray([0]) * (w*h)
    def disk(cx,cy,r,color):
        for y in range(h):
            for x in range(w):
                if (x-cx)**2+(y-cy)**2<=r*r:
                    pixels[y*w+x]=color
    def edge(ax,ay,bx,by,r,color):
        dx,dy=bx-ax,by-ay
        for y in range(h):
            for x in range(w):
                t=max(0,min(1,((x-ax)*dx+(y-ay)*dy)/(dx*dx+dy*dy)))
                if (x-ax-t*dx)**2+(y-ay-t*dy)**2<=r*r:
                    pixels[y*w+x]=color
    disk(64,64,58,1)
    # A distinctive triangular mesh, not the Tailscale brand mark.
    points=((64,31),(35,82),(93,82))
    for a,b in zip(points,points[1:]+points[:1]): edge(*a,*b,4,2)
    for x,y in points:
        disk(x,y,11,2)
        disk(x,y,5,3)
    def chunk(name,data):
        return struct.pack('>I',len(data))+name+data+struct.pack('>I',zlib.crc32(name+data)&0xffffffff)
    raw=b''.join(b'\0'+pixels[y*w:(y+1)*w] for y in range(h))
    return b'\x89PNG\r\n\x1a\n'+chunk(b'IHDR',struct.pack('>IIBBBBB',w,h,8,3,0,0,0))+chunk(b'PLTE',palette)+chunk(b'IDAT',zlib.compress(raw,9))+chunk(b'IEND',b'')

def assets():
    return {'dummy.dat': b'VTNET', 'sce_sys/icon0.png': icon()}

if __name__=='__main__':
    import sys
    assert len(sys.argv)==2, 'provide output directory'
    root=Path(sys.argv[1])
    for name,data in assets().items():
        path=root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(data)
