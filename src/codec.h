#pragma once
#include "kdbx.h"
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
typedef DWORD codec_size;
static inline bool decode64(byte *src,size_t n,byte *dst,codec_size *size) {
    return CryptStringToBinaryA((char *)src,n,CRYPT_STRING_BASE64|CRYPT_STRING_STRICT,dst,size,NULL,NULL);
}
static inline bool encode64(byte *src,size_t n,byte *dst,codec_size *size) {
    return CryptBinaryToStringA(src,n,CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF,(char *)dst,size);
}
#else
#include <strings.h>
#define _stricmp strcasecmp
typedef uint32_t codec_size;
static const char digits64[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static inline bool decode64(byte *src,size_t n,byte *dst,codec_size *size) {
    unsigned bits=0,acc=0,count=0,pads=0;
    for (size_t i=0;i<n;i++) {
        byte c=src[i];
        if (c=='\r' || c=='\n' || c==' ' || c=='\t') continue;
        if (c=='=') { if (++pads>2) return false; continue; }
        const char *d=strchr(digits64,c);
        if (!c || !d || pads) return false;
        acc=(acc<<6)|(unsigned)(d-digits64);
        bits+=6;
        if (bits>=8) {
            bits-=8;
            if (count==*size) return false;
            dst[count++]=(byte)(acc>>bits);
        }
    }
    if (bits!=pads*2 || (acc&((1u<<bits)-1))) return false;
    *size=count;
    return true;
}
static inline bool encode64(byte *src,size_t n,byte *dst,codec_size *size) {
    unsigned bits=0,acc=0,count=0;
    if (4*((n+2)/3)>*size) return false;
    for (size_t i=0;i<n;i++) {
        acc=(acc<<8)|src[i];
        bits+=8;
        while (bits>=6) {
            bits-=6;
            dst[count++]=digits64[(acc>>bits)&63];
        }
    }
    if (bits) dst[count++]=digits64[(acc<<(6-bits))&63];
    while (count%4) dst[count++]='=';
    *size=count;
    return true;
}
#endif

static inline bool decode_id(const char *s,byte out[16]) {
    const char *digits="0123456789abcdef";
    if (strlen(s)!=32) return false;
    for (unsigned i=0;i<16;i++) {
        const char *hi=strchr(digits,s[2*i]),*lo=strchr(digits,s[2*i+1]);
        if (!hi || !lo) return false;
        out[i]=(byte)((hi-digits)*16+(lo-digits));
    }
    return true;
}
