package ch.admin.bj.swiyu.issuer.util;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.CompositeSigner;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.MLDSAKey;

/**
 * PQEID: test-only, picks the JWS signer and header algorithm from the key type, so test
 * helpers work for composite ML-DSA-65-ES256 keys and for pure ML-DSA keys alike.
 */
public final class TestJwsSigners {

    private TestJwsSigners() {
    }

    public static JWSSigner signer(JWK privateKey) throws JOSEException {
        if (privateKey instanceof CompositeMLDSAKey composite) {
            return new CompositeSigner(composite);
        }
        if (privateKey instanceof MLDSAKey mldsa) {
            return new MLDSASigner(mldsa);
        }
        throw new JOSEException("Unsupported test key type: " + privateKey.getKeyType());
    }

    public static JWSAlgorithm algorithm(JWK key) {
        return (JWSAlgorithm) key.getAlgorithm();
    }
}
