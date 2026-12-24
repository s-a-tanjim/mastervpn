/* The server's certificate against the authorities of this computer. */
#include "platform.h"

/* For pStrongSignPara. */
#define CERT_CHAIN_PARA_HAS_EXTRA_FIELDS
#include <windows.h>
#include <wincrypt.h>

#include <string.h>

/* The server's own certificate, in a store with the others it sent. */
static const CERT_CONTEXT *store_chain(HCERTSTORE store, const struct der_certificate *chain, size_t count)
{
	const CERT_CONTEXT *own = NULL;

	for (size_t at = 0; at < count; at++) {
		if (chain[at].length > MAXDWORD ||
		    !CertAddEncodedCertificateToStore(store, X509_ASN_ENCODING, chain[at].bytes, (DWORD)chain[at].length,
						      CERT_STORE_ADD_USE_EXISTING, at == 0 ? &own : NULL))
			break;
		if (at == count - 1)
			return own;
	}
	if (own)
		CertFreeCertificateContext(own);
	return NULL;
}

/* A chain for a TLS server to an authority of the computer's, not of a user's.
 * Revocation is not looked up, as on Linux: nothing may use the network. */
static const CERT_CHAIN_CONTEXT *build_chain(const CERT_CONTEXT *own, HCERTSTORE store)
{
	static char server_usage[] = szOID_PKIX_KP_SERVER_AUTH;
	static char strong[] = szOID_CERT_STRONG_SIGN_OS_1;
	char *usages[] = { server_usage };
	CERT_STRONG_SIGN_PARA signatures = {
		.cbSize = sizeof(signatures),
		.dwInfoChoice = CERT_STRONG_SIGN_OID_INFO_CHOICE,
		.pszOID = strong,
	};
	CERT_CHAIN_PARA wanted = {
		.cbSize = sizeof(wanted),
		.RequestedUsage = {
			.dwType = USAGE_MATCH_TYPE_AND,
			.Usage = { .cUsageIdentifier = 1, .rgpszUsageIdentifier = usages },
		},
		.pStrongSignPara = &signatures,
	};
	const CERT_CHAIN_CONTEXT *result = NULL;

	if (!CertGetCertificateChain(HCCE_LOCAL_MACHINE, own, NULL, store, &wanted,
				     CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AIA, NULL, &result))
		return NULL;
	return result;
}

static bool chain_is_for(const CERT_CHAIN_CONTEXT *chain, wchar_t *host)
{
	SSL_EXTRA_CERT_CHAIN_POLICY_PARA server = {
		.cbSize = sizeof(server),
		.dwAuthType = AUTHTYPE_SERVER,
		.pwszServerName = host,
	};
	CERT_CHAIN_POLICY_PARA policy = { .cbSize = sizeof(policy), .pvExtraPolicyPara = &server };
	CERT_CHAIN_POLICY_STATUS status = { .cbSize = sizeof(status) };

	return chain->TrustStatus.dwErrorStatus == CERT_TRUST_NO_ERROR &&
	       CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &policy, &status) && status.dwError == 0;
}

bool platform_trusts(const struct der_certificate *chain, size_t count, const char *host)
{
	wchar_t name[256];
	const CERT_CONTEXT *own;
	HCERTSTORE store;
	bool trusted = false;

	/* The host is ASCII: channel.c. */
	if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host, -1, name, sizeof(name) / sizeof(name[0])))
		return false;
	store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
	if (!store)
		return false;
	own = store_chain(store, chain, count);
	if (own) {
		const CERT_CHAIN_CONTEXT *built = build_chain(own, store);

		if (built) {
			trusted = chain_is_for(built, name);
			CertFreeCertificateChain(built);
		}
		CertFreeCertificateContext(own);
	}
	CertCloseStore(store, 0);
	return trusted;
}
