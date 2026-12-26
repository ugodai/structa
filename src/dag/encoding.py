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

def dec(data: bytes, offset: int=0):
    """Decode one canonical value and return (value, next_offset).

    This is the inverse of enc() for the repository's language-neutral value
    domain. It rejects trailing bytes only at the caller boundary.
    """
    if not isinstance(data,(bytes,bytearray)): raise CanonicalEncodingError('encoded value must be bytes')
    if offset<0 or offset>=len(data): raise CanonicalEncodingError('truncated value')
    tag=data[offset]; offset+=1
    def take_u32():
        nonlocal offset
        if offset+4>len(data): raise CanonicalEncodingError('truncated u32')
        n=int.from_bytes(data[offset:offset+4],'big'); offset+=4
        return n
    if tag==0: return None,offset
    if tag==1: return False,offset
    if tag==2: return True,offset
    if tag==3:
        if offset>=len(data): raise CanonicalEncodingError('truncated integer sign')
        negative=data[offset]!=0
        if data[offset] not in (0,1): raise CanonicalEncodingError('invalid integer sign')
        offset+=1
        n=take_u32()
        if offset+n>len(data): raise CanonicalEncodingError('truncated integer magnitude')
        magnitude=data[offset:offset+n]; offset+=n
        if n and magnitude[0]==0: raise CanonicalEncodingError('non-minimal integer magnitude')
        if n==0 and negative: raise CanonicalEncodingError('negative zero is non-canonical')
        value=int.from_bytes(magnitude,'big')
        if negative: value=-value
        return value,offset
    if tag==4:
        n=take_u32()
        if offset+n>len(data): raise CanonicalEncodingError('truncated bytes')
        value=bytes(data[offset:offset+n]); offset+=n
        return value,offset
    if tag==5:
        n=take_u32()
        if offset+n>len(data): raise CanonicalEncodingError('truncated string')
        try: value=bytes(data[offset:offset+n]).decode('utf-8')
        except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid UTF-8') from e
        offset+=n
        if unicodedata.normalize('NFC',value)!=value: raise CanonicalEncodingError('string is not NFC')
        return value,offset
    if tag==6:
        n=take_u32(); values=[]
        for _ in range(n):
            value,offset=dec(data,offset); values.append(value)
        return tuple(values),offset
    if tag==7:
        n=take_u32(); values={}
        previous=None
        for _ in range(n):
            kn=take_u32()
            if offset+kn>len(data): raise CanonicalEncodingError('truncated map key')
            try: key=bytes(data[offset:offset+kn]).decode('utf-8')
            except UnicodeDecodeError as e: raise CanonicalEncodingError('invalid UTF-8') from e
            offset+=kn
            if unicodedata.normalize('NFC',key)!=key: raise CanonicalEncodingError('map key is not NFC')
            if previous is not None and key<=previous: raise CanonicalEncodingError('map keys are not strictly sorted')
            previous=key
            value,offset=dec(data,offset); values[key]=value
        return values,offset
    raise CanonicalEncodingError(f'unknown value tag: {tag}')
def actor(a):
    if a is None:return b'\0'
    if not isinstance(a,bytes) or len(a)!=32:raise CanonicalEncodingError('actor must be 32 bytes')
    return b'\1'+a
def encode_atom(t,p,schema=1):return b'\1'+u(schema,16)+u(len(raw(t)),32)+raw(t)+enc(p)
def encode_genesis(a,p,schema=1):return b'\2'+u(schema,16)+actor(a)+enc(p)
def encode_operation(code,version,a,p,parents,schema=1):
    if not parents or any(not isinstance(x,bytes) or len(x)!=32 for x in parents):raise CanonicalEncodingError('OPERATION requires 32-byte parent digests')
    c=raw(code);return b'\3'+u(schema,16)+u(len(c),32)+c+u(version,32)+actor(a)+enc(p)+u(len(parents),32)+b''.join(parents)
