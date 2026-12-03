#!/usr/bin/env python3
"""Deterministic structural fixtures only. No real keys, signatures, ELF or chain tx.
Independent implementers should reproduce these bytes and add real native tx vectors.
"""
import argparse, hashlib, json, struct
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def p(fmt,*args): return struct.pack('<'+fmt,*args)
def h(x): return hashlib.sha512(x).digest()
def c(x): return hashlib.blake2b(x,digest_size=32,person=b'ckb-default-hash').digest()
def field(t,x): return p('HQ',t,len(x))+x
def entry(slot,alg,fam,mode,key,aux):
    fake=b'NONEXECUTABLE structural fixture '+p('I',alg)
    return p('IHHIHHHBBHH',120+len(key)+len(aux),slot,1,alg,fam,1,0x63,mode,2,len(key),len(aux))+c(fake)+h(fake)+key+aux
pk=bytes(i%251 for i in range(1952))
mlkey=h(b'CKB_ACCOUNT_PUBLIC_KEY_V2'+p('II',0x102,len(pk))+pk)
slhkey=bytes(range(48))
entries=entry(1,0x102,2,2,mlkey,b'')+entry(2,0x201,3,1,slhkey,b'\x03\x00')
floor=p('HBBHHII',16,2,0,2,0,0x63,0)
policies=b''.join(p('HBBIHHI',32,op,0,2,2,2,0)+p('HHIHHI',2,0,1,3,0,1) for op in (1,2,6,7))
state=b'CKAS'+p('BBHQIHHHHIIIIIQ',2,0,56,0,0,2,4,16,1,len(entries),len(policies),0,56+len(floor)+len(entries)+len(policies),0,0)+floor+entries+policies
mlproof=b'\x01'+p('HH',1952,3309)+pk+bytes(3309)
slhproof=b'\x01'+p('H',16224)+bytes(16224)
proofs=p('HHI',1,0,len(mlproof))+mlproof+p('HHI',2,0,len(slhproof))+slhproof
witness=b'CKAW'+p('BBHQHHIII',2,1,32,0,2,0,len(proofs),0,32+len(proofs))+proofs
# Actual ABI fixture digest is synthetic, not a signed transaction.
digest=h(b'NONCONSENSUS structural ABI fixture')
request=b'CKVR'+p('BBHIHBBHHHHIIII',2,0,40,0x102,1,1,2,1,1,64,64,0,len(mlproof),40+64+64+len(mlproof),0)+digest+mlkey+mlproof
# Independent header readers: enforce structural lengths, reserved and exact boundaries;
# not full kernel validation and never authorize any fixture.
def state_ok(b):
    if len(b)<56 or b[:4]!=b'CKAS': return False
    v,status,head,seq,flags,n,np,fl,dp,al,pl,rl,total,res,delay=struct.unpack_from('<BBHQIHHHHIIIIIQ',b,4)
    if (v,status,head,seq,flags,n,np,fl,dp,rl,res,delay)!=(2,0,56,0,0,2,4,16,1,0,0,0) or total!=len(b) or total!=56+fl+al+pl: return False
    if b[56:72]!=floor: return False
    off=72
    for expected in (1,2):
        if off+120>72+al: return False
        length,slot,weight,alg,fam,profile,caps,mode,abi,kl,aux=struct.unpack_from('<IHHIHHHBBHH',b,off)
        if slot!=expected or length!=120+kl+aux or off+length>72+al or (weight,profile,caps,abi)!=(1,1,0x63,2): return False
        if (alg,fam,mode,kl,aux)!=((0x102,2,2,64,0) if expected==1 else (0x201,3,1,48,2)): return False
        off+=length
    return off==72+al and b[off:]==policies

def witness_ok(b):
    if len(b)<32 or b[:4]!=b'CKAW': return False
    v,op,head,seq,ac,ec,al,el,total=struct.unpack_from('<BBHQHHIII',b,4)
    if (v,op,head,seq,ac,ec,el)!=(2,1,32,0,2,0,0) or total!=len(b) or total!=32+al: return False
    off=32
    for expected in (1,2):
        if off+8>len(b): return False
        slot,res,n=struct.unpack_from('<HHI',b,off)
        if slot!=expected or res or not 0<n<=131072 or off+8+n>len(b): return False
        off+=8+n
    return off==len(b)

def request_ok(b):
    if len(b)<40 or b[:4]!=b'CKVR': return False
    v,flags,head,alg,slot,op,mode,prof,dp,dl,kl,al,pl,total,res=struct.unpack_from('<BBHIHBBHHHHIIII',b,4)
    return (v,flags,head,alg,slot,op,mode,prof,dp,dl,kl,al,res)==(2,0,40,0x102,1,1,2,1,1,64,64,0,0) and 0<pl<=131072 and total==len(b)==40+dl+kl+al+pl

fixtures={'state-balanced.bin':state,'witness-spend-STRUCTURAL.bin':witness,'abi-request-STRUCTURAL.bin':request}
assert len(state)==554 and len(witness)==21541 and len(request)==5434, (len(state),len(witness),len(request))
checks=0
for name,b,validate,offsets in [('state',state,state_ok,(0,4,6,40,44,56,76)),('witness',witness,witness_ok,(0,4,6,16,28,32,34)),('abi',request,request_ok,(0,4,6,20,32,36))]:
    assert validate(b); checks+=1
    for off in offsets:
        m=bytearray(b); m[off]^=1; m=bytes(m)
        assert not validate(m),(name,off); checks+=1
        fixtures[f'negative-{name}-offset-{off}.bin']=m
    for suffix,m in [('truncated',b[:-1]),('trailing',b+b'\0')]:
        assert not validate(m); checks+=1
        fixtures[f'negative-{name}-{suffix}.bin']=m
# TLV framing example intentionally not a complete transaction transcript.
example=field(1,b'CKB_ACCOUNT_AUTHORIZATION_V2')+field(2,b'\x02')+field(3,bytes(32))
fixtures['tlv-framing-example.bin']=example
meta={'warning':'STRUCTURAL ONLY. Fake public keys, zero signatures, non-executable code references. Never deploy or authorize. No valid native transaction or cryptographic signature vector.', 'state_data_bytes':len(state),'occupied_capacity_ckb':len(state)+141,'witness_payload_bytes':len(witness),'abi_request_bytes':len(request),'tlv_example_sha512':h(example).hex(),'files':{k:{'bytes':len(v),'sha256':hashlib.sha256(v).hexdigest()} for k,v in sorted(fixtures.items())}}
fixtures['manifest.json']=(json.dumps(meta,indent=2,sort_keys=True)+'\n').encode()
args=argparse.ArgumentParser(); args.add_argument('--check',action='store_true'); a=args.parse_args()
for name,data in fixtures.items():
    path=ROOT/'vectors'/name
    if a.check: assert path.read_bytes()==data,name
    else: path.write_bytes(data)
print(f'PASS: {checks} structural checks; {len(fixtures)} deterministic files; no cryptographic or VM validation.')
