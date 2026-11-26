package ch.admin.bj.swiyu.issuer.util;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.bc.BouncyCastleProviderSingleton;
import com.nimbusds.jose.jwk.CompositeMLDSAKey;
import com.nimbusds.jose.jwk.KeyUse;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.text.ParseException;
import java.util.Date;
import java.util.Map;

/**
 * PQEID: test-only generator for composite ML-DSA-65-ES256 keys, with the same builder
 * style as nimbus' MLDSAKeyGenerator (nimbus has no composite key generator).
 */
public final class CompositeTestKeyGenerator {

    private static final String BC_ALGORITHM = "MLDSA65-ECDSA-P256-SHA512";

    private String kid;
    private KeyUse use;
    private Date issueTime;

    public CompositeTestKeyGenerator keyID(String kid) {
        this.kid = kid;
        return this;
    }

    public CompositeTestKeyGenerator keyUse(KeyUse use) {
        this.use = use;
        return this;
    }

    public CompositeTestKeyGenerator issueTime(Date issueTime) {
        this.issueTime = issueTime;
        return this;
    }

    public CompositeMLDSAKey generate() throws JOSEException {
        try {
            if (Security.getProvider(BouncyCastleProviderSingleton.getInstance().getName()) == null) {
                Security.addProvider(BouncyCastleProviderSingleton.getInstance());
            }
            KeyPair kp = KeyPairGenerator
                    .getInstance(BC_ALGORITHM, BouncyCastleProviderSingleton.getInstance())
                    .generateKeyPair();
            Map<String, Object> json = CompositeMLDSAKey.fromJCA(kp.getPublic(), kp.getPrivate())
                    .toJSONObject();
            if (kid != null) {
                json.put("kid", kid);
            }
            if (use != null) {
                json.put("use", use.identifier());
            }
            if (issueTime != null) {
                json.put("iat", issueTime.getTime() / 1000);
            }
            return CompositeMLDSAKey.parse(json);
        } catch (GeneralSecurityException | ParseException e) {
            throw new JOSEException("Composite test key generation failed: " + e.getMessage(), e);
        }
    }
}
