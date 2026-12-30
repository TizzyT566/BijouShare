using System.Security.Cryptography;
using Android.Content;
using Android.Security.Keystore;
using BijouShare.Client;
using BijouShare.Shared;
using Java.Security;
using Javax.Crypto;
using CipherMode = Javax.Crypto.CipherMode;
using Javax.Crypto.Spec;
using Application = Android.App.Application;

namespace BijouShare.Mobile;

internal static class Phone
{
    internal const string Authority = "com.tizzyt.bijoushare.documents";
    private static readonly Lazy<DirectoryClient> Instance = new(() =>
    {
        var client = new DirectoryClient(new PhoneVault(Application.Context));
        client.Changed += NotifyFiles;
        return client;
    });
    public static DirectoryClient Client => Instance.Value;
    public static RemoteFiles Files => new(Client);

    private static readonly Lazy<AndroidUpdates?> Updater = new(() =>
    {
        var context = Application.Context;
        using var info = context.PackageManager!.GetPackageInfo(context.PackageName!, 0)!;
        try
        {
            using var asset = context.Assets!.Open("ClientUpdate.pub");
            byte[] key = new byte[AndroidRelease.PublicKeySize];
            asset.ReadExactly(key);
            if (asset.ReadByte() != -1 || !Version.TryParse(info.VersionName, out var version)) return null;
            return new(Path.Combine(context.NoBackupFilesDir!.AbsolutePath, "updates"), key,
                version, info.LongVersionCode, (path, name, code) => AndroidInstaller.ValidateArchive(context, path, name, code));
        }
        catch (Exception) { return null; } // Standalone developer builds may have no publisher key.
    });
    public static AndroidUpdates? Updates => Updater.Value;

    public static void CheckUpdates(AndroidOffer? requested = null)
    {
        if (Updates is not { } updates || !Client.Configured) return;
        _ = Task.Run(() => updates.CheckAsync(Client.UpdateSources(), () => Client.Current.AutoDownloadUpdates, requested));
    }

    public static void NotifyFiles()
    {
        var resolver = Application.Context.ContentResolver!;
        resolver.NotifyChange(Android.Provider.DocumentsContract.BuildRootsUri(Authority)!, null, (NotifyChangeFlags)0);
        resolver.NotifyChange(Android.Net.Uri.Parse("content://" + Authority + "/document")!, null, (NotifyChangeFlags)0);
    }
}

// User/profile-specific key, excluded from Android backups. A device restore
// without the wrapping key must never silently substitute a different identity.
internal sealed class PhoneVault : IProfileStore
{
    private const string Alias = "BijouShare.profile.v1";
    private readonly string path;
    private readonly IKey key;
    private readonly object gate = new();

    public PhoneVault(Context context)
    {
        path = Path.Combine(context.NoBackupFilesDir!.AbsolutePath, "profile.bin");
        using var keys = KeyStore.GetInstance("AndroidKeyStore")!;
        keys.Load(null);
        if (keys.ContainsAlias(Alias))
            key = keys.GetKey(Alias, null) ?? throw new CryptographicException("Device key unavailable.");
        else
        {
            if (File.Exists(path)) throw new CryptographicException("Cannot open this device profile.");
            using var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, "AndroidKeyStore")!;
            using var spec = new KeyGenParameterSpec.Builder(Alias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
                .SetKeySize(256)!.SetBlockModes(KeyProperties.BlockModeGcm)!
                .SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)!.Build();
            generator.Init(spec);
            key = generator.GenerateKey()!;
        }
    }

    private byte[] Transform(byte[] data, bool encrypt, byte purpose)
    {
        lock (gate)
        {
            using var cipher = Cipher.GetInstance("AES/GCM/NoPadding")!;
            if (encrypt)
            {
                cipher.Init(CipherMode.EncryptMode, key);
                cipher.UpdateAAD([1, purpose]);
                return [..cipher.GetIV()!, ..cipher.DoFinal(data)!];
            }
            if (data.Length < 28) throw new CryptographicException("Truncated profile.");
            using var spec = new GCMParameterSpec(128, data, 0, 12);
            cipher.Init(CipherMode.DecryptMode, key, spec);
            cipher.UpdateAAD([1, purpose]);
            return cipher.DoFinal(data, 12, data.Length - 12)!;
        }
    }
    public byte[] Wrap(byte[] data) => Transform(data, true, 1);
    public byte[] Unwrap(byte[] data) => Transform(data, false, 1);

    public Profile? Load()
    {
        if (!File.Exists(path)) return null;
        var clear = Transform(File.ReadAllBytes(path), false, 2);
        try { return Wire.Decode<Profile>(clear); }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }

    public void Save(Profile profile)
    {
        var clear = Wire.Encode(profile);
        try
        {
            var encrypted = Transform(clear, true, 2);
            using (var stream = File.Create(path + ".tmp"))
            {
                stream.Write(encrypted);
                stream.Flush(true);
            }
            File.Move(path + ".tmp", path, true);
        }
        finally { CryptographicOperations.ZeroMemory(clear); }
    }
}
