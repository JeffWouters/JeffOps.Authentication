using System.Security.Cryptography;
using JeffOps.Authentication.Application.Abstractions;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace JeffOps.Authentication.Infrastructure.Server;

/// <summary>
/// Creates a token whose key signs remotely (<see cref="IRemoteSigner"/>: Key Vault) without blocking a thread on the remote
/// call. The token is built twice by the same <see cref="JsonWebTokenHandler"/>, so header, payload and encryption are exactly
/// what the handler makes: the first time only to learn the bytes to sign, then the signature is awaited, and the second time
/// the handler receives it for exactly those bytes. Should the second build sign other bytes (it doesn't: the handler is
/// deterministic for a given descriptor), the key signs them synchronously, so a token is never issued with a wrong signature.
/// </summary>
internal static class RemoteTokenSigning
{
    /// <summary>Whether <paramref name="credentials"/> sign remotely with an algorithm this class can hash for.</summary>
    public static bool SignsRemotely(SigningCredentials? credentials) =>
        credentials is { Key: RsaSecurityKey { Rsa: IRemoteSigner } } && Hash(credentials.Algorithm) is not null;

    /// <summary>
    /// The token <paramref name="handler"/> creates from <paramref name="descriptor"/>, signed remotely and awaited; null when
    /// the descriptor's key doesn't sign remotely (the caller creates the token as usual).
    /// </summary>
    public static async Task<string?> CreateTokenAsync(JsonWebTokenHandler handler, SecurityTokenDescriptor descriptor, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(handler);
        ArgumentNullException.ThrowIfNull(descriptor);
        if (descriptor.SigningCredentials is not { Key: RsaSecurityKey { Rsa: IRemoteSigner remote } key } original
            || Hash(original.Algorithm) is not { } hash)
        {
            return null;
        }

        var deferred = new DeferredSigning(original);
        descriptor.SigningCredentials = new SigningCredentials(key, original.Algorithm) { CryptoProviderFactory = deferred };
        try
        {
            _ = handler.CreateToken(descriptor);
            var input = deferred.Input ?? throw new InvalidOperationException("The token handler signed nothing.");
            deferred.Signature = await remote.SignHashAsync(HashData(hash.Name, input), hash.Name, hash.Padding, cancellationToken).ConfigureAwait(false);
            return handler.CreateToken(descriptor);
        }
        finally
        {
            descriptor.SigningCredentials = original;
        }
    }

    private static (HashAlgorithmName Name, RSASignaturePadding Padding)? Hash(string algorithm) => algorithm switch
    {
        SecurityAlgorithms.RsaSha256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
        SecurityAlgorithms.RsaSha384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pkcs1),
        SecurityAlgorithms.RsaSha512 => (HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1),
        SecurityAlgorithms.RsaSsaPssSha256 => (HashAlgorithmName.SHA256, RSASignaturePadding.Pss),
        SecurityAlgorithms.RsaSsaPssSha384 => (HashAlgorithmName.SHA384, RSASignaturePadding.Pss),
        SecurityAlgorithms.RsaSsaPssSha512 => (HashAlgorithmName.SHA512, RSASignaturePadding.Pss),
        _ => null,
    };

    private static byte[] HashData(HashAlgorithmName name, byte[] input) =>
        name == HashAlgorithmName.SHA256 ? SHA256.HashData(input)
        : name == HashAlgorithmName.SHA384 ? SHA384.HashData(input)
        : SHA512.HashData(input);

    /// <summary>
    /// Hands the token handler a signature provider that records what it is asked to sign (the first build) and answers with
    /// the awaited signature when asked for exactly those bytes again (the second build).
    /// </summary>
    private sealed class DeferredSigning(SigningCredentials original) : CryptoProviderFactory
    {
        public byte[]? Input { get; set; }

        public byte[]? Signature { get; set; }

        public SigningCredentials Original { get; } = original;

        public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm) => new Provider(this, key, algorithm);

        public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm, bool cacheProvider) => new Provider(this, key, algorithm);

        public override void ReleaseSignatureProvider(SignatureProvider signatureProvider) => signatureProvider?.Dispose();

        private sealed class Provider : SignatureProvider
        {
            private readonly DeferredSigning _owner;

            public Provider(DeferredSigning owner, SecurityKey key, string algorithm)
                : base(key, algorithm)
            {
                _owner = owner;
                WillCreateSignatures = true;
            }

            public override byte[] Sign(byte[] input)
            {
                ArgumentNullException.ThrowIfNull(input);
                return SignSpan(input);
            }

            public override byte[] Sign(byte[] input, int offset, int count) => SignSpan(input.AsSpan(offset, count));

            public override bool Sign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
            {
                var signature = SignSpan(data);
                if (signature.Length > destination.Length)
                {
                    bytesWritten = 0;
                    return false;
                }

                signature.CopyTo(destination);
                bytesWritten = signature.Length;
                return true;
            }

            public override bool Verify(byte[] input, byte[] signature) =>
                throw new NotSupportedException("Only for signing.");

            protected override void Dispose(bool disposing)
            {
            }

            private byte[] SignSpan(ReadOnlySpan<byte> data)
            {
                if (_owner.Signature is null)
                {
                    // First build: remember the bytes; the result is thrown away.
                    _owner.Input = data.ToArray();
                    return new byte[((RsaSecurityKey)Key).Rsa.KeySize / 8];
                }

                if (data.SequenceEqual(_owner.Input))
                {
                    return _owner.Signature;
                }

                // Never the awaited signature over other bytes: those are signed as they would have been without this class.
                var (name, padding) = Hash(_owner.Original.Algorithm) ?? throw new CryptographicException("Unsupported algorithm.");
                return ((RsaSecurityKey)_owner.Original.Key).Rsa.SignData(data.ToArray(), name, padding);
            }
        }
    }
}

/// <summary>
/// Signs access and ID tokens (and any other token the remote key signs) without blocking a thread on Key Vault: runs just
/// before OpenIddict's own token creation, which then finds the token made and does nothing.
/// </summary>
internal sealed class GenerateRemotelySignedToken : IOpenIddictServerHandler<OpenIddictServerEvents.GenerateTokenContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.GenerateTokenContext>()
            .AddFilter<OpenIddictServerHandlerFilters.RequireJsonWebTokenFormat>()
            .UseSingletonHandler<GenerateRemotelySignedToken>()
            .SetOrder(OpenIddictServerHandlers.Protection.GenerateIdentityModelToken.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(OpenIddictServerEvents.GenerateTokenContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (!string.IsNullOrEmpty(context.Token) || !RemoteTokenSigning.SignsRemotely(context.SigningCredentials))
        {
            return;
        }

        context.Token = await RemoteTokenSigning.CreateTokenAsync(context.SecurityTokenHandler, context.SecurityTokenDescriptor, context.CancellationToken).ConfigureAwait(false);
    }
}
