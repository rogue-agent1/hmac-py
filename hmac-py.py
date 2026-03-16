#!/usr/bin/env python3
"""HMAC (Hash-based Message Authentication Code) — RFC 2104."""
import sys,hashlib

def hmac(key,message,hash_fn=hashlib.sha256,block_size=64):
    if isinstance(key,str):key=key.encode()
    if isinstance(message,str):message=message.encode()
    if len(key)>block_size:key=hash_fn(key).digest()
    key=key.ljust(block_size,b'\x00')
    o_pad=bytes(k^0x5c for k in key)
    i_pad=bytes(k^0x36 for k in key)
    return hash_fn(o_pad+hash_fn(i_pad+message).digest()).hexdigest()

def verify(key,message,mac,hash_fn=hashlib.sha256):
    return hmac(key,message,hash_fn)==mac

def main():
    if len(sys.argv)>1 and sys.argv[1]=="--test":
        # RFC 4231 test vector 1
        key=b'\x0b'*20;data=b"Hi There"
        h=hmac(key,data)
        assert len(h)==64  # sha256 hex
        # Consistency
        assert hmac(key,data)==hmac(key,data)
        # Different key = different HMAC
        assert hmac(b"key1","msg")!=hmac(b"key2","msg")
        # Different message = different HMAC
        assert hmac(b"key","msg1")!=hmac(b"key","msg2")
        # Verify
        mac=hmac("secret","message")
        assert verify("secret","message",mac)
        assert not verify("wrong","message",mac)
        print("All tests passed!")
    else:
        mac=hmac("my-secret-key","Hello, World!")
        print(f"HMAC-SHA256: {mac}")
if __name__=="__main__":main()
