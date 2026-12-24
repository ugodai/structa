import unicodedata
class CanonicalEncodingError(ValueError): pass
def u(n,bits):
    if isinstance(n,bool) or not isinstance(n,int) or not 0<=n<(1<<bits): raise CanonicalEncodingError(f'u{bits} out of range')
    return n.to_bytes(bits//8,'big')
def raw(s):
    if not isinstance(s,str): raise CanonicalEncodingError('expected string')
    return unicodedata.normalize('NFC',s).encode()
def enc(v):
    if v is None:return b'\0'
    if v is False:return b'\1'
    if v is True:return b'\2'
    if isinstance(v,int):
        x=abs(v); m=b'' if not x else x.to_bytes((x.bit_length()+7)//8,'big')
        return b'\3'+bytes([v<0])+u(len(m),32)+m
    if isinstance(v,bytes):return b'\4'+u(len(v),32)+v
    if isinstance(v,str):
        x=raw(v);return b'\5'+u(len(x),32)+x
    if isinstance(v,(list,tuple)):return b'\6'+u(len(v),32)+b''.join(enc(x) for x in v)
    if isinstance(v,dict):
        p=sorted((raw(k),x) for k,x in v.items())
        if any(p[i-1][0]==p[i][0] for i in range(1,len(p))):raise CanonicalEncodingError('duplicate NFC map key')
        return b'\7'+u(len(p),32)+b''.join(u(len(k),32)+k+enc(x) for k,x in p)
    raise CanonicalEncodingError(f'unsupported type: {type(v).__name__}')
def actor(a):
    if a is None:return b'\0'
    if not isinstance(a,bytes) or len(a)!=32:raise CanonicalEncodingError('actor must be 32 bytes')
    return b'\1'+a
def encode_atom(t,p,schema=1):return b'\1'+u(schema,16)+u(len(raw(t)),32)+raw(t)+enc(p)
def encode_genesis(a,p,schema=1):return b'\2'+u(schema,16)+actor(a)+enc(p)
def encode_operation(code,version,a,p,parents,schema=1):
    if not parents or any(not isinstance(x,bytes) or len(x)!=32 for x in parents):raise CanonicalEncodingError('OPERATION requires 32-byte parent digests')
    c=raw(code);return b'\3'+u(schema,16)+u(len(c),32)+c+u(version,32)+actor(a)+enc(p)+u(len(parents),32)+b''.join(parents)
