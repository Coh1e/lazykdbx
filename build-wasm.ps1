$ErrorActionPreference='Stop'
Push-Location $PSScriptRoot
$oldCache=$env:EM_CACHE
try {
    $deps='build/deps'
    if (!(Test-Path "$deps/monocypher.c")) { & ./build.ps1 }
    $archive="$deps/bearssl-0.6.tar.gz"
    if (!(Test-Path $archive)) {
        curl.exe --fail --silent --show-error --location --proto '=https' https://www.bearssl.org/bearssl-0.6.tar.gz -o $archive
        if ($LASTEXITCODE) {throw 'Cannot download BearSSL'}
    }
    if ((Get-FileHash $archive).Hash -ne '6705BBA1714961B41A728DFC5DEBBE348D2966C117649392F8C8139EFC83FF14') {throw 'BearSSL hash mismatch'}
    tar.exe -xf $archive -C $deps bearssl-0.6
    if ($LASTEXITCODE) {throw 'Cannot extract BearSSL'}
    $br="$deps/bearssl-0.6"
    $xml="$deps/libexpat-R_2_8_1/expat/lib"
    $z="$deps/zlib-1.3.2"
    $files=@('src/kdbx.c','src/edit.c','src/layout.c','src/entries.c','src/wasm/api.c',"$deps/monocypher.c")
    $files+= 'xmlparse','xmlrole','xmltok','random_getentropy'|ForEach-Object {"$xml/$_.c"}
    $files+= 'inflate','inftrees','inffast','zutil','crc32','adler32','deflate','trees'|ForEach-Object {"$z/$_.c"}
    $files+= 'hash/sha2small','hash/sha2big','mac/hmac','codec/enc32be','codec/enc64be','codec/dec32be','codec/dec64be','codec/enc32le','codec/dec32le'|ForEach-Object {"$br/src/$_.c"}
    $files+= 'aes_ct','aes_ct_dec','aes_ct_enc','aes_ct_cbcenc','aes_ct_cbcdec'|ForEach-Object {"$br/src/symcipher/$_.c"}
    New-Item -ItemType Directory -Force build/web |Out-Null
    $env:EM_CACHE=Join-Path $PWD build/em-cache
    emcc -O2 -std=gnu11 -DXML_STATIC -Isrc/wasm "-I$deps" "-I$br/inc" "-I$br/src" "-I$xml" "-I$z" @files --no-entry -sMODULARIZE=1 -sEXPORT_ES6=1 -sALLOW_MEMORY_GROWTH=1 -sABORTING_MALLOC=0 -sSTACK_SIZE=1048576 -sEXPORTED_RUNTIME_METHODS=HEAPU8 -o build/web/core.mjs
    if ($LASTEXITCODE) {throw 'WebAssembly build failed'}
    Copy-Item src/wasm/*.mjs,src/wasm/index.html,src/wasm/style.css build/web/ -Force
} finally {$env:EM_CACHE=$oldCache; Pop-Location}
