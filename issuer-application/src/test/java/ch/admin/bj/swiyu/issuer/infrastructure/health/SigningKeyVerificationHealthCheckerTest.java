package ch.admin.bj.swiyu.issuer.infrastructure.health;

import ch.admin.bj.swiyu.issuer.common.config.ApplicationProperties;
import ch.admin.bj.swiyu.issuer.common.config.SdjwtProperties;
import ch.admin.bj.swiyu.issuer.domain.openid.credentialrequest.holderbinding.KeyResolver;
import ch.admin.bj.swiyu.issuer.service.JwsSignatureFacade;
import ch.admin.bj.swiyu.jwssignatureservice.factory.strategy.KeyStrategyException;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import ch.admin.bj.swiyu.issuer.util.CompositeTestKeyGenerator;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.CompositeSigner;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.MLDSAKeyGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.Status;

import java.text.ParseException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Unit tests for shared abstract signing key verification health checker logic.
 */
class SigningKeyVerificationHealthCheckerTest {

    private KeyResolver keyResolver;
    private JwsSignatureFacade jwsSignatureFacade;
    private SdjwtProperties properties;
    private ApplicationProperties applicationProperties;

    // Concrete minimal subclass to expose performCheck
    private static class TestChecker extends AbstractSigningKeyVerificationHealthChecker<SdjwtProperties> {
        protected TestChecker(KeyResolver keyResolver, JwsSignatureFacade jwsSignatureFacade, SdjwtProperties properties,
                              ApplicationProperties applicationProperties) {
            super(keyResolver, jwsSignatureFacade, properties, applicationProperties);
        }
    }

    @BeforeEach
    void setup() throws JOSEException, KeyStrategyException, ParseException {
        keyResolver = Mockito.mock(KeyResolver.class);
        jwsSignatureFacade = Mockito.mock(JwsSignatureFacade.class);
        properties = new SdjwtProperties();
        properties.setVerificationMethod("did:example:123#key-1");
        applicationProperties = Mockito.mock(ApplicationProperties.class);
        when(applicationProperties.acceptedSignatureJwsAlgorithms())
                .thenReturn(ch.admin.bj.swiyu.jwtutil.SignatureVerifiers.MIGRATION_DEFAULT);

        // Mock DID resolution (KeyResolver, JWK in and out) with the public half of a composite
        // ML-DSA-65-ES256 signing key, and a signer for its private half.
        var compositeKey = new CompositeTestKeyGenerator().keyID("test-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1")).thenReturn(JWK.parse(compositeKey.toPublicJWK().toJSONString()));

        JWSSigner signer = new CompositeSigner(compositeKey);
        when(jwsSignatureFacade.createSigner(any(), any(), any())).thenReturn(signer);
    }

    @Test
    void performCheck_successfulVerification_setsUpStatus() {
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties, applicationProperties);
        Health.Builder builder = Health.up(); // initial state, will be overridden
        checker.performCheck(builder);
        var result = builder.build();
        assertEquals(Status.UP, result.getStatus());
        assertTrue(result.getDetails().containsKey("signingKeyVerificationMethod"));
        assertEquals("did:example:123#key-1", result.getDetails().get("signingKeyVerificationMethod"));
    }

    @Test
    void performCheck_failedDidResolution_setsDownStatus() {
        properties.setVerificationMethod("did:example:unknown#k1");
        when(keyResolver.resolveKey("did:example:unknown#k1")).thenReturn(null); // simulate failure
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties, applicationProperties);
        Health.Builder builder = Health.up();
        checker.performCheck(builder);
        var result = builder.build();
        assertEquals(Status.DOWN, result.getStatus());
        assertTrue(result.getDetails().containsKey("failedDids"));
        assertEquals("did:example:unknown#k1", result.getDetails().get("failedDids"));
    }

    @Test
    void performCheck_earlierMldsa44Key_setsDownStatus() throws Exception {
        // Arrange: an earlier pure ML-DSA-44 signing key, under the default (contract) policy
        var mldsaKey = new MLDSAKeyGenerator(JWSAlgorithm.ML_DSA_44).keyID("test-key").generate();
        when(keyResolver.resolveKey("did:example:123#key-1")).thenReturn(mldsaKey.toPublicJWK());
        when(jwsSignatureFacade.createSigner(any(), any(), any())).thenReturn(new MLDSASigner(mldsaKey));
        var checker = new TestChecker(keyResolver, jwsSignatureFacade, properties, applicationProperties);

        // Act
        Health.Builder builder = Health.up();
        checker.performCheck(builder);

        // Assert
        assertEquals(Status.DOWN, builder.build().getStatus());
    }
}

