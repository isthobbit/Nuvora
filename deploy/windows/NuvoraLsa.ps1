# Grants and removes Windows logon rights for one account through the LSA API, without
# rewriting the rest of the local security policy (unlike a secedit export/import).
# Dot-sourced by Install-NuvoraService.ps1 and Uninstall-NuvoraService.ps1.

if (-not ('NuvoraLsa' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;

public static class NuvoraLsa
{
    [StructLayout(LayoutKind.Sequential)]
    struct LSA_UNICODE_STRING { public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }

    [StructLayout(LayoutKind.Sequential)]
    struct LSA_OBJECT_ATTRIBUTES
    {
        public int Length; public IntPtr RootDirectory; public IntPtr ObjectName;
        public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
    }

    [DllImport("advapi32.dll")]
    static extern uint LsaOpenPolicy(IntPtr systemName, ref LSA_OBJECT_ATTRIBUTES attributes, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")]
    static extern uint LsaAddAccountRights(IntPtr handle, byte[] sid, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")]
    static extern uint LsaRemoveAccountRights(IntPtr handle, byte[] sid, bool allRights, LSA_UNICODE_STRING[] rights, uint count);
    [DllImport("advapi32.dll")]
    static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")]
    static extern int LsaNtStatusToWinError(uint status);

    const uint POLICY_CREATE_ACCOUNT = 0x00000010;
    const uint POLICY_LOOKUP_NAMES = 0x00000800;
    const uint STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034;

    static IntPtr Open()
    {
        var attributes = new LSA_OBJECT_ATTRIBUTES();
        attributes.Length = Marshal.SizeOf(typeof(LSA_OBJECT_ATTRIBUTES));
        IntPtr handle;
        Check(LsaOpenPolicy(IntPtr.Zero, ref attributes, POLICY_CREATE_ACCOUNT | POLICY_LOOKUP_NAMES, out handle));
        return handle;
    }

    static void Check(uint status)
    {
        if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
    }

    static byte[] SidBytes(string sid)
    {
        var s = new SecurityIdentifier(sid);
        var bytes = new byte[s.BinaryLength];
        s.GetBinaryForm(bytes, 0);
        return bytes;
    }

    public static void Add(string sid, string[] rights)
    {
        var strings = new LSA_UNICODE_STRING[rights.Length];
        try
        {
            for (int i = 0; i < rights.Length; i++)
            {
                strings[i].Buffer = Marshal.StringToHGlobalUni(rights[i]);
                strings[i].Length = (ushort)(rights[i].Length * 2);
                strings[i].MaximumLength = (ushort)(rights[i].Length * 2 + 2);
            }
            IntPtr handle = Open();
            try { Check(LsaAddAccountRights(handle, SidBytes(sid), strings, (uint)strings.Length)); }
            finally { LsaClose(handle); }
        }
        finally
        {
            foreach (var s in strings) if (s.Buffer != IntPtr.Zero) Marshal.FreeHGlobal(s.Buffer);
        }
    }

    public static void RemoveAll(string sid)
    {
        IntPtr handle = Open();
        try
        {
            uint status = LsaRemoveAccountRights(handle, SidBytes(sid), true, null, 0);
            if (status != STATUS_OBJECT_NAME_NOT_FOUND) Check(status);  // no rights at all is fine
        }
        finally { LsaClose(handle); }
    }
}
'@
}

# The service account may run scheduled tasks, and may never sign in any other way.
$NuvoraServiceRights = @(
    'SeBatchLogonRight',                  # Log on as a batch job (needed by the task)
    'SeDenyInteractiveLogonRight',        # no signing in at the keyboard
    'SeDenyRemoteInteractiveLogonRight',  # no Remote Desktop
    'SeDenyNetworkLogonRight'             # no access to this PC over the network as this account
)
