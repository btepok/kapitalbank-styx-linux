// Patches StyxCrypto.dll for wine-mono: Mono's X509Certificate.Handle is not a CERT_CONTEXT and its
// X509Certificate(IntPtr) ctor does not take one. Styx.Crypto relies on both, so:
//   call X509Certificate::get_Handle()      -> call CAPI::WineCtxOf(X509Certificate)   (context built from raw data)
//   call X509Certificate::.ctor(IntPtr)     -> call CAPI::WineRawOf(IntPtr) + X509Certificate::.ctor(byte[])
// plus two more wine-mono quirks, see below.
// usage: cecil-patch <original StyxCrypto.dll> <patched StyxCrypto.dll>
using Mono.Cecil;
using Mono.Cecil.Cil;
using System.Runtime.InteropServices;

var asm = AssemblyDefinition.ReadAssembly(args[0]);
var mod = asm.MainModule;
var ts = mod.TypeSystem;
var capi = mod.Types.First(t => t.FullName == "Styx.Crypto.CAPI");

TypeReference x509 = null; MethodReference getHandle = null, ctorPtr = null;
foreach (var m in mod.GetMemberReferences().OfType<MethodReference>())
{
    if (m.DeclaringType.FullName != "System.Security.Cryptography.X509Certificates.X509Certificate") continue;
    x509 = m.DeclaringType;
    if (m.Name == "get_Handle") getHandle = m;
    if (m.Name == ".ctor" && m.Parameters.Count == 1 && m.Parameters[0].ParameterType.FullName == "System.IntPtr") ctorPtr = m;
}
if (x509 == null) throw new Exception("X509Certificate not referenced");
var bytes = new ArrayType(ts.Byte);
var getRaw = new MethodReference("GetRawCertData", bytes, x509) { HasThis = true };
var ctorBytes = new MethodReference(".ctor", ts.Void, x509) { HasThis = true };
ctorBytes.Parameters.Add(new ParameterDefinition(bytes));
var marshal = new TypeReference("System.Runtime.InteropServices", "Marshal", mod, ts.CoreLibrary);
var readInt32 = new MethodReference("ReadInt32", ts.Int32, marshal);
readInt32.Parameters.Add(new ParameterDefinition(ts.IntPtr)); readInt32.Parameters.Add(new ParameterDefinition(ts.Int32));
var readIntPtr = new MethodReference("ReadIntPtr", ts.IntPtr, marshal);
readIntPtr.Parameters.Add(new ParameterDefinition(ts.IntPtr)); readIntPtr.Parameters.Add(new ParameterDefinition(ts.Int32));
var copy = new MethodReference("Copy", ts.Void, marshal);
copy.Parameters.Add(new ParameterDefinition(ts.IntPtr)); copy.Parameters.Add(new ParameterDefinition(bytes));
copy.Parameters.Add(new ParameterDefinition(ts.Int32)); copy.Parameters.Add(new ParameterDefinition(ts.Int32));

// [DllImport("crypt32.dll")] static extern IntPtr WineCertCreate(uint enc, byte[] data, uint cb) -> CertCreateCertificateContext
var pinv = new MethodDefinition("WineCertCreate", MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.PInvokeImpl | MethodAttributes.HideBySig, ts.IntPtr);
pinv.Parameters.Add(new ParameterDefinition("enc", ParameterAttributes.None, ts.UInt32));
pinv.Parameters.Add(new ParameterDefinition("data", ParameterAttributes.None, bytes));
pinv.Parameters.Add(new ParameterDefinition("cb", ParameterAttributes.None, ts.UInt32));
var cref = mod.ModuleReferences.FirstOrDefault(r => r.Name.ToLower() == "crypt32.dll");
if (cref == null) { cref = new ModuleReference("crypt32.dll"); mod.ModuleReferences.Add(cref); }
pinv.PInvokeInfo = new PInvokeInfo(PInvokeAttributes.CallConvWinapi | PInvokeAttributes.NoMangle, "CertCreateCertificateContext", cref);
pinv.ImplAttributes = MethodImplAttributes.PreserveSig;
capi.Methods.Add(pinv);

// static IntPtr WineCtxOf(X509Certificate c):
//   Styx certificate that already owns a CERT_CONTEXT -> that context (keeps CERT_KEY_PROV_INFO etc.),
//   otherwise a fresh context built from the raw data.
var styxCert = mod.Types.First(t => t.FullName == "Styx.Crypto.X509Certificates.X509Certificate2");
var ctxField = styxCert.Fields.First(f => f.Name == "m_safeCertContext");
var safeHandle = new TypeReference("System.Runtime.InteropServices", "SafeHandle", mod, ts.CoreLibrary);
var isInvalid = new MethodReference("get_IsInvalid", ts.Boolean, safeHandle) { HasThis = true };
var dangerous = new MethodReference("DangerousGetHandle", ts.IntPtr, safeHandle) { HasThis = true };
var ctxOf = new MethodDefinition("WineCtxOf", MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig, ts.IntPtr);
ctxOf.Parameters.Add(new ParameterDefinition("c", ParameterAttributes.None, x509));
ctxOf.Body.Variables.Add(new VariableDefinition(bytes)); ctxOf.Body.Variables.Add(new VariableDefinition(styxCert)); ctxOf.Body.InitLocals = true;
{
    var il = ctxOf.Body.GetILProcessor(); var notnull = il.Create(OpCodes.Nop); var raw = il.Create(OpCodes.Nop);
    il.Emit(OpCodes.Ldarg_0); il.Emit(OpCodes.Brtrue_S, notnull);
    il.Emit(OpCodes.Ldsfld, new FieldReference("Zero", ts.IntPtr, ts.IntPtr)); il.Emit(OpCodes.Ret);
    il.Append(notnull);
    il.Emit(OpCodes.Ldarg_0); il.Emit(OpCodes.Isinst, styxCert); il.Emit(OpCodes.Stloc_1);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Brfalse, raw);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Ldfld, ctxField); il.Emit(OpCodes.Brfalse, raw);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Ldfld, ctxField); il.Emit(OpCodes.Callvirt, isInvalid); il.Emit(OpCodes.Brtrue, raw);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Ldfld, ctxField); il.Emit(OpCodes.Callvirt, dangerous); il.Emit(OpCodes.Ret);
    il.Append(raw);
    il.Emit(OpCodes.Ldarg_0); il.Emit(OpCodes.Callvirt, getRaw); il.Emit(OpCodes.Stloc_0);
    il.Emit(OpCodes.Ldc_I4, 0x10001); il.Emit(OpCodes.Ldloc_0); il.Emit(OpCodes.Ldloc_0); il.Emit(OpCodes.Ldlen); il.Emit(OpCodes.Conv_U4);
    il.Emit(OpCodes.Call, pinv); il.Emit(OpCodes.Ret);
}
capi.Methods.Add(ctxOf);

// static byte[] WineRawOf(IntPtr ctx) { int n = ReadInt32(ctx, 16); var r = new byte[n]; Copy(ReadIntPtr(ctx, 8), r, 0, n); return r; }
// CERT_CONTEXT (x64): +0 dwCertEncodingType, +8 pbCertEncoded, +16 cbCertEncoded; x86: +4, +8
var rawOf = new MethodDefinition("WineRawOf", MethodAttributes.Static | MethodAttributes.Assembly | MethodAttributes.HideBySig, bytes);
rawOf.Parameters.Add(new ParameterDefinition("ctx", ParameterAttributes.None, ts.IntPtr));
rawOf.Body.Variables.Add(new VariableDefinition(ts.Int32)); rawOf.Body.Variables.Add(new VariableDefinition(bytes)); rawOf.Body.InitLocals = true;
{
    var il = rawOf.Body.GetILProcessor();
    var sizeOf = new MethodReference("get_Size", ts.Int32, ts.IntPtr);
    il.Emit(OpCodes.Ldarg_0); il.Emit(OpCodes.Call, sizeOf); il.Emit(OpCodes.Ldc_I4_2); il.Emit(OpCodes.Mul);
    il.Emit(OpCodes.Call, readInt32); il.Emit(OpCodes.Stloc_0);
    il.Emit(OpCodes.Ldloc_0); il.Emit(OpCodes.Newarr, ts.Byte); il.Emit(OpCodes.Stloc_1);
    il.Emit(OpCodes.Ldarg_0); il.Emit(OpCodes.Call, sizeOf); il.Emit(OpCodes.Call, readIntPtr);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Ldc_I4_0); il.Emit(OpCodes.Ldloc_0); il.Emit(OpCodes.Call, copy);
    il.Emit(OpCodes.Ldloc_1); il.Emit(OpCodes.Ret);
}
capi.Methods.Add(rawOf);

int nh = 0, nc = 0, nk = 0;
foreach (var t in mod.GetTypes())
    foreach (var m in t.Methods.Where(m => m.HasBody && m != ctxOf && m != rawOf))
    {
        var il = m.Body.GetILProcessor();
        foreach (var ins in m.Body.Instructions.ToList())
        {
            // Mono's KeyContainerPermission / KeyContainerPermissionAccessEntry reject valid flag values
            // ("Invalid enum ..."), and CAS demands are no-ops there anyway: drop the whole
            // "new KeyContainerPermission(..) [.AccessEntries.Add(..)] .Demand()" statement group
            if (ins.OpCode == OpCodes.Newobj && ins.Operand is MethodReference kc && kc.DeclaringType.Name == "KeyContainerPermission" && ins.Previous != null)
            {
                var range = new List<Instruction> { ins.Previous };
                Instruction e = ins; bool ok = false;
                for (int k = 0; e != null && k < 40; k++, e = e.Next)
                {
                    range.Add(e);
                    if (e.OpCode.FlowControl == FlowControl.Branch || e.OpCode.FlowControl == FlowControl.Cond_Branch) break;
                    if (e.OpCode == OpCodes.Callvirt && e.Operand is MethodReference dm && dm.Name == "Demand") { ok = true; break; }
                }
                if (!ok) throw new Exception($"KeyContainerPermission pattern not recognised in {t.Name}.{m.Name}");
                foreach (var r in range) { r.OpCode = OpCodes.Nop; r.Operand = null; }
                nk++; Console.WriteLine($"  KeyContainerPermission demand removed: {t.Name}.{m.Name}");
                continue;
            }
            if ((ins.OpCode != OpCodes.Call && ins.OpCode != OpCodes.Callvirt) || ins.Operand is not MethodReference mr) continue;
            // get_Handle may be referenced through the derived Styx type as well
            if (mr.Name == "get_Handle" && mr.Parameters.Count == 0 && mr.ReturnType.FullName == "System.IntPtr" &&
                (mr.DeclaringType.FullName == x509.FullName || mr.DeclaringType.FullName == "Styx.Crypto.X509Certificates.X509Certificate2"))
            {
                // in a constructor taking the source (native context / another certificate) use that source:
                // the context of a Styx certificate carries the key provider info, raw data does not
                var p0 = m.IsConstructor && m.Parameters.Count == 1 ? m.Parameters[0].ParameterType.FullName : "";
                var prev = ins.Previous;
                if (p0 == "System.IntPtr" && prev != null && prev.OpCode == OpCodes.Ldarg_0)
                { prev.OpCode = OpCodes.Ldarg_1; ins.OpCode = OpCodes.Nop; ins.Operand = null; Console.WriteLine($"  Handle -> native arg: {t.Name}.{m.Name}"); }
                else
                {
                    if (p0 == x509.FullName && prev != null && prev.OpCode == OpCodes.Ldarg_0) { prev.OpCode = OpCodes.Ldarg_1; Console.WriteLine($"  Handle -> source cert: {t.Name}.{m.Name}"); }
                    else Console.WriteLine($"  Handle: {t.Name}.{m.Name}");
                    ins.OpCode = OpCodes.Call; ins.Operand = ctxOf;
                }
                nh++;
            }
            else if (ctorPtr != null && mr.FullName == ctorPtr.FullName && ins.OpCode == OpCodes.Call)
            { il.InsertBefore(ins, il.Create(OpCodes.Call, rawOf)); ins.Operand = ctorBytes; nc++; Console.WriteLine($"  ctor(IntPtr): {t.Name}.{m.Name}"); }
        }
    }
Console.WriteLine($"patched get_Handle: {nh}, ctor(IntPtr): {nc}, KeyContainerPermission demands removed: {nk}");
// native side: Wine cannot load third-party CNG providers and cannot sign CMS with their keys,
// so P/Invokes go to our helper DLLs (they forward whatever they do not implement)
var redirect = new Dictionary<string, string> { ["crypt32.dll"] = "crypt3x.dll", ["bcrypt.dll"] = "bcrypx.dll", ["ncrypt.dll"] = "ncrypx.dll" };
foreach (var r in mod.ModuleReferences)
    if (redirect.TryGetValue(r.Name.ToLower(), out var to)) { Console.WriteLine($"module {r.Name} -> {to}"); r.Name = to; }
asm.Write(args[1]);
