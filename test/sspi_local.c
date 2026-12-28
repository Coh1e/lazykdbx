/* Same-process SSPI integrity control only. No sockets, token logging or key export. */
#define SECURITY_WIN32
#include <windows.h>
#include <security.h>
#include <stdio.h>

static SECURITY_STATUS integrity(CtxtHandle *from,CtxtHandle *to) {
    SecPkgContext_Sizes sizes;
    SECURITY_STATUS rc=QueryContextAttributesW(from,SECPKG_ATTR_SIZES,&sizes);
    if(rc!=SEC_E_OK) return rc;
    if(!sizes.cbMaxSignature || sizes.cbMaxSignature>65536) return SEC_E_UNSUPPORTED_FUNCTION;
    char data[]="public-control";
    void *sig=VirtualAlloc(NULL,sizes.cbMaxSignature,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
    if(!sig) return SEC_E_INSUFFICIENT_MEMORY;
    SecBuffer pair[]={{sizeof data-1,SECBUFFER_DATA,data},{sizes.cbMaxSignature,SECBUFFER_TOKEN,sig}};
    SecBufferDesc msg={SECBUFFER_VERSION,2,pair};
    ULONG qop=0;
    rc=MakeSignature(from,0,&msg,0);
    if(rc==SEC_E_OK) rc=VerifySignature(to,&msg,0,&qop);
    SecureZeroMemory(sig,sizes.cbMaxSignature);
    VirtualFree(sig,0,MEM_RELEASE);
    return rc;
}
int main(int argc,char **argv) {
    BOOL kerberos=argc==2 && !strcmp(argv[1],"--kerberos");
    if(argc!=1 && !kerberos) return 2;
    WCHAR *package=kerberos?L"Kerberos":L"Negotiate";
    HANDLE token;
    TOKEN_ELEVATION elevation;
    DWORD n;
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token)) return 2;
    BOOL ok=GetTokenInformation(token,TokenElevation,&elevation,sizeof elevation,&n);
    CloseHandle(token);
    if(!ok || elevation.TokenIsElevated) return 2;
    CredHandle cred[2];
    CtxtHandle ctx[2];
    ULONG flags[2]={0};
    TimeStamp expiry;
    SECURITY_STATUS rc=SEC_E_INTERNAL_ERROR;
    SecBuffer packet[2]={{0,SECBUFFER_TOKEN,NULL},{0,SECBUFFER_TOKEN,NULL}};
    SecBufferDesc desc[2]={{SECBUFFER_VERSION,1,&packet[0]},{SECBUFFER_VERSION,1,&packet[1]}};
    BOOL done[2]={FALSE,FALSE};
    int result=1;
    for(int i=0;i<2;i++) {
        SecInvalidateHandle(&cred[i]);
        SecInvalidateHandle(&ctx[i]);
    }
    for(int i=0;i<2;i++) {
        rc=AcquireCredentialsHandleW(NULL,package,i?SECPKG_CRED_INBOUND:SECPKG_CRED_OUTBOUND,
                                     NULL,NULL,NULL,NULL,&cred[i],&expiry);
        if(rc!=SEC_E_OK) {
            printf("acquire %s failed\n",i?"inbound":"outbound");
            goto cleanup;
        }
    }
    for(int step=0;step<10;step++) {
        int i=step%2;
        CtxtHandle *old=SecIsValidHandle(&ctx[i])?&ctx[i]:NULL;
        if(done[i] || (step && !packet[1-i].cbBuffer)) goto cleanup;
        if(!i)
            rc=InitializeSecurityContextW(&cred[0],old,L"cifs/localhost",
                ISC_REQ_CONNECTION|ISC_REQ_INTEGRITY|ISC_REQ_ALLOCATE_MEMORY,0,SECURITY_NATIVE_DREP,
                step?&desc[1]:NULL,0,&ctx[0],&desc[0],&flags[0],&expiry);
        else
            rc=AcceptSecurityContext(&cred[1],old,&desc[0],
                ASC_REQ_CONNECTION|ASC_REQ_INTEGRITY|ASC_REQ_ALLOCATE_MEMORY,SECURITY_NATIVE_DREP,
                &ctx[1],&desc[1],&flags[1],&expiry);
        SecBuffer *in=&packet[1-i];
        if(in->pvBuffer) {
            SecureZeroMemory(in->pvBuffer,in->cbBuffer);
            FreeContextBuffer(in->pvBuffer);
            *in=(SecBuffer){0,SECBUFFER_TOKEN,NULL};
        }
        printf("step=%d status=%08lx\n",step,(DWORD)rc);
        if(rc!=SEC_E_OK && rc!=SEC_I_CONTINUE_NEEDED) goto cleanup;
        done[i]=rc==SEC_E_OK;
        if(done[0] && done[1] && !packet[i].cbBuffer) break;
    }
    if(!done[0] || !done[1] || !(flags[0]&ISC_RET_INTEGRITY) ||
       !(flags[1]&ASC_RET_INTEGRITY)) goto cleanup;
    if(!kerberos) {
        SecPkgContext_NegotiationInfoW info={0};
        rc=QueryContextAttributesW(&ctx[0],SECPKG_ATTR_NEGOTIATION_INFO,&info);
        if(rc!=SEC_E_OK || !info.PackageInfo) goto cleanup;
        printf("provider=%ls\n",info.PackageInfo->Name);
        FreeContextBuffer(info.PackageInfo);
    } else puts("provider=Kerberos");
    rc=integrity(&ctx[0],&ctx[1]);
    if(rc==SEC_E_OK) rc=integrity(&ctx[1],&ctx[0]);
    if(rc==SEC_E_OK) {
        puts("PASS SSPI local bidirectional integrity only");
        result=0;
    }
cleanup:
    if(result) printf("incomplete status=%08lx\n",(DWORD)rc);
    for(int i=0;i<2;i++) {
        if(packet[i].pvBuffer) {
            SecureZeroMemory(packet[i].pvBuffer,packet[i].cbBuffer);
            FreeContextBuffer(packet[i].pvBuffer);
        }
        if(SecIsValidHandle(&ctx[i])) DeleteSecurityContext(&ctx[i]);
        if(SecIsValidHandle(&cred[i])) FreeCredentialsHandle(&cred[i]);
    }
    return result;
}
