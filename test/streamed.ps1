# Windows PowerShell 5.1 WinRT projection. Synthetic marker only.
param([switch]$Read)
$ErrorActionPreference='Stop'
$fileType=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]
$handlerType=[Windows.Storage.StreamedFileDataRequestedHandler,Windows.Storage,ContentType=WindowsRuntime]
$handler=[Delegate]::CreateDelegate($handlerType,[IDisposable].GetMethod('Dispose'))
$op=$fileType::CreateStreamedFileAsync("probe-$([guid]::NewGuid()).txt",$handler,$null)
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$method=[System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
} | Select-Object -First 1
function Resolve-StorageFile($operation) {
$task=$method.MakeGenericMethod($fileType).Invoke($null,@($operation))
if (!$task.Wait(5000)) {throw 'timeout'}
return $task.Result
}
$local=Resolve-StorageFile ($fileType::GetFileFromPathAsync($PSCommandPath))
if ($local.Path -ne $PSCommandPath) {throw "local file path control failed"}
"PASS local StorageFile path matches probe script"
$item=Resolve-StorageFile $op
if (!$item) {throw 'No StorageFile returned'}
"StorageFile created. Path length=$($item.Path.Length) exists=$([IO.File]::Exists($item.Path))"
if (!$Read) {return}
$metadata=Join-Path $env:windir 'System32\WinMetadata'
$compiler=New-Object Microsoft.CSharp.CSharpCodeProvider
$params=New-Object System.CodeDom.Compiler.CompilerParameters
$params.GenerateInMemory=$true
foreach ($lib in @("$metadata\Windows.Storage.winmd","$metadata\Windows.Foundation.winmd",
    [System.WindowsRuntimeSystemExtensions].Assembly.Location,'System.dll','System.Core.dll',
    [Reflection.Assembly]::LoadWithPartialName('System.Runtime').Location,
    [Reflection.Assembly]::LoadWithPartialName('System.IO').Location)) {
    $null=$params.ReferencedAssemblies.Add($lib)
}
$source=@'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using Windows.Storage;
using Microsoft.Win32.SafeHandles;
public static class StreamTest {
    [ComImport,Guid("5CA296B2-2C25-4D22-B785-B885C8201E6A"),InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface HandleAccess {
        [PreserveSig] int Create(uint access,uint share,uint options,IntPtr handler,out IntPtr file);
    }
    static int calls;
    static volatile bool expired;
    static readonly byte[] marker=System.Text.Encoding.ASCII.GetBytes("public-probe");
    static void Supply(StreamedFileDataRequest request) {
        Interlocked.Increment(ref calls);
        var wrap=typeof(WindowsRuntimeStreamExtensions).GetMethod("AsStreamForWrite",
            new Type[]{typeof(Windows.Storage.Streams.IOutputStream)});
        using (var output=(Stream)wrap.Invoke(null,new object[]{request})) {
            if (!expired) output.Write(marker,0,marker.Length);
        }
    }
    public static int Handle(StorageFile item) {
        IntPtr raw;
        int hr=((HandleAccess)(object)item).Create(0x120089,7,0,IntPtr.Zero,out raw);
        if (hr>=0) using (var handle=new SafeFileHandle(raw,true)) {
            if (handle.IsInvalid) throw new IOException();
        }
        return hr;
    }
    static Stream Open(StorageFile file) {
        var open=typeof(System.IO.WindowsRuntimeStorageExtensions).GetMethod("OpenStreamForReadAsync",
            new Type[]{typeof(IStorageFile)});
        return ((System.Threading.Tasks.Task<Stream>)open.Invoke(null,new object[]{file})).Result;
    }
    public static void Probe(System.Reflection.MethodInfo method) {
        var op=StorageFile.CreateStreamedFileAsync(Guid.NewGuid()+".txt",Supply,null);
        var item=((System.Threading.Tasks.Task<StorageFile>)method.Invoke(null,new object[]{op})).Result;
        Console.WriteLine("before read handle HRESULT={0:X8} calls={1}",Handle(item),calls);
        using (var first=Open(item)) {
            if (first.ReadByte()!=marker[0] || calls!=1) throw new IOException();
            expired=true;
            Console.WriteLine("held second byte match={0} calls={1}",first.ReadByte()==marker[1],calls);
        }
        using (var next=Open(item)) {
            var data=new byte[marker.Length];
            int n=next.Read(data,0,data.Length);
            Console.WriteLine("reopen bytes={0} match={1} calls={2} path length={3}",n,
                BitConverter.ToString(data)==BitConverter.ToString(marker),calls,item.Path.Length);
        }
        Console.WriteLine("streamed handle HRESULT={0:X8} calls={1}",Handle(item),calls);
    }
}
'@
$compiled=$compiler.CompileAssemblyFromSource($params,$source)
if ($compiled.Errors.HasErrors) {throw ($compiled.Errors -join [Environment]::NewLine)}
$null=$compiled.CompiledAssembly
if ([StreamTest]::Handle($local) -ne 0) {throw 'Local handle failed'}
'PASS local StorageFile handle'
[StreamTest]::Probe($method.MakeGenericMethod($fileType))
