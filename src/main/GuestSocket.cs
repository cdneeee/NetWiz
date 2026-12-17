using System;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

// VMware's Windows vSockets provider advertises a dynamic address family.
// Use the device and sockaddr_vm layout from VMware's vmci_sockets.h.
public static class GuestSocket
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr security,
        uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint code, ref uint input, uint inputSize,
        out uint output, uint outputSize, out uint bytes, IntPtr overlapped);

    private static uint Query(uint code)
    {
        using (SafeFileHandle device = CreateFile(@"\\.\VMCI", 0x80000000u, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
        {
            uint input = uint.MaxValue, value, bytes;
            if (device.IsInvalid || !DeviceIoControl(device, code, ref input, 4, out value, 4, out bytes, IntPtr.Zero))
                throw new IOException("VMware vSockets is unavailable. Check the VMware VMCI driver.");
            return value;
        }
    }

    public static AddressFamily Family() { return (AddressFamily)Query(0x81032068u); }

    public static string Fingerprint(byte[] certificate)
    {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(certificate)).Replace("-", "").ToLowerInvariant();
    }

    public static bool MatchSecret(string expected, string supplied)
    {
        if (expected == null || supplied == null || expected.Length != supplied.Length) return false;
        int different = 0;
        for (int i = 0; i < expected.Length; i++) different |= expected[i] ^ supplied[i];
        return different == 0;
    }

    public static string RandomSecret()
    {
        byte[] bytes = new byte[32];
        using (RandomNumberGenerator random = RandomNumberGenerator.Create())
            random.GetBytes(bytes);
        return BitConverter.ToString(bytes).Replace("-", "").ToLowerInvariant();
    }

    public static string EnrollmentProof(string key, string challenge, string pin)
    {
        using (HMACSHA256 hmac = new HMACSHA256(Utf8.GetBytes(key)))
        {
            byte[] message = Utf8.GetBytes("netwiz-guest-enrollment-v1:" + challenge + ":" + pin);
            return BitConverter.ToString(hmac.ComputeHash(message)).Replace("-", "").ToLowerInvariant();
        }
    }

    public static SslStream AuthenticateGuest(Stream stream, string fingerprint)
    {
        return OpenTls(stream, (sender, cert, chain, errors) =>
            cert != null && MatchSecret(fingerprint, Fingerprint(cert.GetRawCertData())));
    }

    public static SslStream AuthenticateHost(Stream stream, System.Security.Cryptography.X509Certificates.X509Certificate certificate)
    {
        SslStream tls = new SslStream(stream);
        try
        {
            var handshake = tls.AuthenticateAsServerAsync(certificate, false, SslProtocols.Tls12, false);
            if (!handshake.Wait(3500)) throw new IOException("Guest TLS handshake timed out.");
            return tls;
        }
        catch { tls.Dispose(); throw; }
    }

    // Enrollment exchanges only a random challenge before proving that the
    // presented certificate belongs to the helper that received the installer.
    public static SslStream BeginEnrollment(Stream stream)
    {
        return OpenTls(stream, (sender, cert, chain, errors) => cert != null);
    }

    private static SslStream OpenTls(Stream stream, RemoteCertificateValidationCallback verify)
    {
        SslStream tls = new SslStream(stream, false, verify);
        try
        {
            tls.AuthenticateAsClient("NetWiz Guest Helper", null, SslProtocols.Tls12, false);
            return tls;
        }
        catch { tls.Dispose(); throw; }
    }

    private const int MaxMessage = 1024 * 1024;
    private static readonly Encoding Utf8 = new UTF8Encoding(false, true);

    public static void WriteMessage(Stream stream, string json)
    {
        byte[] bytes = Utf8.GetBytes(json);
        if (bytes.Length > MaxMessage) throw new IOException("The NetWiz message is too large.");
        using (BinaryWriter writer = new BinaryWriter(stream, Utf8, true))
        {
            writer.Write(bytes.Length);
            writer.Write(bytes);
            writer.Flush();
        }
    }

    public static string ReadMessage(Stream stream)
    {
        // A per-read idle timeout alone lets an incomplete request hold the
        // single guest listener indefinitely. Apply one budget to the frame.
        int timeout = stream.CanTimeout ? stream.ReadTimeout : -1;
        var clock = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            byte[] header = ReadExactly(stream, 4, timeout, clock);
            int length = header[0] | (header[1] << 8) | (header[2] << 16) | (header[3] << 24);
            if (length <= 0 || length > MaxMessage) throw new IOException("Invalid NetWiz message size.");
            return Utf8.GetString(ReadExactly(stream, length, timeout, clock));
        }
        finally { if (timeout > 0) stream.ReadTimeout = timeout; }
    }

    private static byte[] ReadExactly(Stream stream, int length, int timeout, System.Diagnostics.Stopwatch clock)
    {
        byte[] bytes = new byte[length];
        int offset = 0;
        while (offset < length)
        {
            if (timeout > 0)
            {
                long remaining = timeout - clock.ElapsedMilliseconds;
                if (remaining <= 0) throw new IOException("NetWiz message timed out.");
                stream.ReadTimeout = (int)remaining;
            }
            int count = stream.Read(bytes, offset, length - offset);
            if (count == 0) throw new EndOfStreamException();
            offset += count;
        }
        return bytes;
    }

    private sealed class VmEndpoint : EndPoint
    {
        public override AddressFamily AddressFamily { get { return family; } }
        public readonly uint Cid;
        private readonly uint port;
        private readonly AddressFamily family;

        public VmEndpoint(AddressFamily family, uint cid, uint port)
        {
            this.family = family;
            this.Cid = cid;
            this.port = port;
        }

        public override SocketAddress Serialize()
        {
            SocketAddress address = new SocketAddress(family, 16);
            for (int i = 0; i < 4; i++)
            {
                address[4 + i] = (byte)(port >> (i * 8));
                address[8 + i] = (byte)(Cid >> (i * 8));
            }
            return address;
        }

        public override EndPoint Create(SocketAddress address)
        {
            uint cid = 0, port = 0;
            for (int i = 0; i < 4; i++)
            {
                port |= ((uint)address[4 + i]) << (i * 8);
                cid |= ((uint)address[8 + i]) << (i * 8);
            }
            return new VmEndpoint(family, cid, port);
        }
    }

    public static Socket Listen(uint port)
    {
        AddressFamily family = Family();
        Socket socket = new Socket(family, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            socket.Bind(new VmEndpoint(family, uint.MaxValue, port));
            socket.Listen(8);
            return socket;
        }
        catch { socket.Dispose(); throw; }
    }

    public static Stream AcceptHost(Socket listener)
    {
        Socket socket = listener.Accept();
        try
        {
            VmEndpoint peer = (VmEndpoint)socket.RemoteEndPoint;
            // VMware reserves CID 2 for the host.
            if (peer.Cid != 2) { socket.Dispose(); return null; }
            socket.ReceiveTimeout = 3500;
            socket.SendTimeout = 3500;
            return new NetworkStream(socket, true);
        }
        catch { socket.Dispose(); throw; }
    }

    public static Stream Connect(uint cid, uint port, int timeout)
    {
        AddressFamily family = Family();
        Socket socket = new Socket(family, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            // SO_VMCI_CONNECT_TIMEOUT takes milliseconds on Windows.
            socket.SetSocketOption((SocketOptionLevel)family, (SocketOptionName)6, 1800);
            socket.Connect(new VmEndpoint(family, cid, port));
            socket.ReceiveTimeout = timeout;
            socket.SendTimeout = timeout;
            return new NetworkStream(socket, true);
        }
        catch { socket.Dispose(); throw; }
    }
}
