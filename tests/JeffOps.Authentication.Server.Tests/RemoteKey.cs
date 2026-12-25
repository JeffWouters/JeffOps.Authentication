using System.Security.Cryptography;
using JeffOps.Authentication.Application.Abstractions;

namespace JeffOps.Authentication.Server.Tests;

/// <summary>A signing key provider whose key signs "remotely": counted, awaited or (refused path) blocking.</summary>
internal sealed class RemoteKey : ITokenKeyProvider
{
    public const string KeyId = "remote-v1";

    private readonly CountingRsa _rsa;

    public RemoteKey()
    {
        PrivateKey = RSA.Create(2048);
        PublicKey = RSA.Create();
        PublicKey.ImportParameters(PrivateKey.ExportParameters(false));
        _rsa = new CountingRsa(PrivateKey);
    }

    public event EventHandler? KeysChanged { add { } remove { } }

    public RSA PrivateKey { get; }

    public RSA PublicKey { get; }

    public int AsyncSigns => _rsa.AsyncSigns;

    public int SyncSigns => _rsa.SyncSigns;

    public IReadOnlyList<SigningKey> GetSigningKeys() => [new SigningKey(KeyId, _rsa, DateTimeOffset.MinValue)];
}

internal sealed class CountingRsa : RSA, IRemoteSigner
{
    private readonly RSA _key;
    private int _async;
    private int _sync;

    public CountingRsa(RSA key)
    {
        _key = key;
        KeySizeValue = key.KeySize;
        LegalKeySizesValue = [new KeySizes(key.KeySize, key.KeySize, 0)];
    }

    public int AsyncSigns => Volatile.Read(ref _async);

    public int SyncSigns => Volatile.Read(ref _sync);

    public override RSAParameters ExportParameters(bool includePrivateParameters) =>
        includePrivateParameters ? throw new CryptographicException("The private key stays remote.") : _key.ExportParameters(false);

    public override void ImportParameters(RSAParameters parameters) => throw new NotSupportedException();

    public override byte[] SignHash(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding)
    {
        Interlocked.Increment(ref _sync);
        return _key.SignHash(hash, hashAlgorithm, padding);
    }

    public async Task<byte[]> SignHashAsync(byte[] hash, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding, CancellationToken cancellationToken)
    {
        await Task.Yield();
        Interlocked.Increment(ref _async);
        return _key.SignHash(hash, hashAlgorithm, padding);
    }

    public override bool VerifyHash(byte[] hash, byte[] signature, HashAlgorithmName hashAlgorithm, RSASignaturePadding padding) =>
        _key.VerifyHash(hash, signature, hashAlgorithm, padding);

    public override byte[] Encrypt(byte[] data, RSAEncryptionPadding padding) => _key.Encrypt(data, padding);

    public override byte[] Decrypt(byte[] data, RSAEncryptionPadding padding) => throw new NotSupportedException();
}
