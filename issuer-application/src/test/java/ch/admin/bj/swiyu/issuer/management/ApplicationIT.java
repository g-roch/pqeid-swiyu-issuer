package ch.admin.bj.swiyu.issuer.management;

import ch.admin.bj.swiyu.issuer.PostgreSQLContainerInitializer;
import ch.admin.bj.swiyu.issuer.infrastructure.web.management.CredentialManagementController;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MLDSASigner;
import com.nimbusds.jose.crypto.MLDSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.MLDSAKey;
import com.nimbusds.jose.jwk.gen.MLDSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.ContextConfiguration;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.text.ParseException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest
@Testcontainers
@ActiveProfiles("test")
@ContextConfiguration(initializers = PostgreSQLContainerInitializer.class)
public class ApplicationIT {

    // PQEID: shared composite ML-DSA-65-ES256 key (kid "testkey"), reused by
    // CredentialOfferCreateJwtIT to sign the management request JWT (JWTResolveRequestWrapper)
    // and the "data_integrity" JWT (DataIntegrityService); both are checked against the issuer
    // policy. The public key is whitelisted in application-testjwt.yml (authentication-jwks /
    // data-integrity-jwks).
    public static final String privateKey = """
            {
            "kty":"AKP",
            "alg":"ML-DSA-65-ES256",
            "kid":"testkey",
            "pub":"ONZ5Bjzufw7wTSgb-xKm8t4EcxXxI8Pn2f3Ig1kJNasQpSgVcCvrXWh0hMxs_v7_5GlvPnlKyrKEOdfcAqRnHWD5c45zcjoeETsc7yf1BvymF7JsQRQqNizDnhrvALkofTnsEtEhJ0Ex5QDh8uH_Jg4KVDuWBd0o4qRkp7Qg4L9Y8lxxoCZT4FeXwHS0tkcjoN8RY7poUz1q518XJ7yaVFE9AoA9K9CEobw542_8w0YmGWa9Kytzoafnk6M8AD9Yi5xmvnLVR4KeodfpRsQ3e3OioDfttd01Oldd5rrgHLNGSbEXtUrMm5tg3x4AYdiVErt5KJp6cAGk4-2qadXHREb5zFRllcBaHkJhobSQ9g9_EOl5oaxUVzDJ6ORP2MmFupu42ler58QTDhPWr7SSBq8VWVeVIEyAmYBi0U7qgI_moXCZMufukC3PpAg4XsZvbEEtWVS8wyva_jUDE_fU3UgnjhHsZFe1w0-0Ye9NJKju8caZ2lFBZQenZen5F-SkCFCnjFDxUD6OwgbW5oV3mxG7zfKf4LnpZ5YDSKMkN8f7ZXpCV9kQdabWBGnjYoyml8vE0Y9YrBUOE_a7pTyyXrjjQaH1592X4qURgG7qgbT22WsGHa3QEReXdjwu_bt0CavImTE_CSQ4y7PUTuX2sJJz5EDzaakkL2s3s796QiVPyGYwrtNEydQHEIoZ0Q5XpIEd_7zhYdNo1Q0SSPDFIHsasxzqSlUjVt2uYpAp7tJkLiGKA8-qP1QHJG3eZEm_n27ESGn4TgvtLcJhr57AteNyujTTiL2t8dZ0ERT6GJSZnuyq3zi5-sGH-y2XbPwQRlMbeeA4hPbFyvQSwDvJdYSogB7O-dqgLmhrHK3MePw0GJx9vj8tMNu_J1-PkMCSGbqmvK5y84CFkQuCyiY18ncET_eGB5AJaMZGBhiKJbwoh_xbyB17tFDfvUAf2zvT_XXB_dfwU5Ah5h1DZ5gOPB2eIdG0SSgE0M72ynyyPm92E59FC-deHsfs8YyZE8ZKlVM-2z69aap7JI5EZxE25ziOBXXhUhF0Xd-Xbcka_NsSONE_peTQiIEdE8mlPr-kvlLE9Tl9ab8RXuvgRiET3yPGXDRckDtLhZKS0Rz4bsXMjKNLZBR7eqGI12CFxJ1DFa78I-hXwrlbEm34b2IDvET4dfadJyKCreHTtrjl9N3ffy4Uyem7F0PX1LOelK1wFbmK2HVXO6JyMkaDXVbwKQNnp033LCCNXcxK6skwaT5JBRfJzOwxxG4-Lekblyg2zP7Ehb_vw59CmiuhJv3h5Mu-oF9LPqvoAbZSaXaQwVp7Iqly6wxyi5CujIyz3hBNktDpXSKV2qfdV9Xh1lRIRqmr53k6zp-_44Du5oukTZCF8TjFLCnNtqmkEhGsxKAKjXsX5Wmkr-J097G_scBpNE6VINmU9oIMk_DH0u9P32goxtsED-TQ7-Z14UX-ZMaDOCipVph2nmsbln1exfRGOsIFNnfg5H_7YKzAWB1Dmdo-JhPlaaaK0Bsxt4_0_qj_ZZBQLl01IaQWrK8-rXrAecfednltV8ABLwSBpu70KOIqgjpaxPvL1nWYMhmykQRY8tHye9K-a84yVSKZcfqW5QUTNfsRsMwF6KN9eIxGBA2DImZ2uROEwnEoJoeE3uXDRZkL1EaPw9gPXhrA_h7OhBuXXjljoeX62Ng3e6eZnkbNAjaIkCgS43A-HyV9KCPH_CXp4p-Hop0pyFvWLBi1-iFLnXyUuWd0K9dCNomAUHjI5guLzucJdLN7JUyw7HiCxE0krEUF9a0ETmPXBaXNm17zcj3wEo-TI_ntttrA_pun_dVGNVpzO0VO9EfBT6UCX680XkRJzwZduD4nonVJTTp78eZTJrweMKPW-SJn9C1CorPkGnVeY9aSonzcnSc4U1cj6CU_NH3gOWHcotnSuegvJa0ObOaeC2W7K83cU78hE0DMiZkcgUNolRv1XfZkquJXcDCAsGyEDfhpMNlKHwP7YvwO7LcOSfzu7IUmJhQnBUi9fSmt9bBl28uiNrWbZSjCB2j_6QjQMzonvX7G_OtP44_bXA5ikl5FU7CMBaJVUnzy2UbFTRJ210umFwy3SaRX-mxc5tCUa_4hb7C9aCO2ah22dXjy3NHUY28tMc8DDGTc1mANmi75uU3VDv4xwgmigIlROavpHmRwH6jPWsZ4eP-TS6Xi0DhUIbFo6S6zgvaA0c40aB3y0sgda6bw3GM3W3UuKyaD51zMsJfCnZa8S5vTDZpJX8OLwvR_0Rg3rvvVVLV1J0rqhZLUZIJyQSNeFvfNKl58bIbGiPAjKDQ9F9-ya_CEVmGxE2LN0AVsg6hLG9_Ffyai6MMXd0fF1ojQ_7cu2-P0J-1vRvLJxttJfyw4dlJAWKez-m_M7MLZTc8EPcmKyGQe50o0WvlcIqSpck25hMx7FvWporp-UpPX51Xbd11OEazstp7WL1BBuULwfNTVFF5Us1BnRXUmIzyfvQDVm3LwQl8DenXaqW-dzQCBTfU7u6TSD5bEufoN_dbLP6jiNBS-ZEbx4p9O-S5w55V_fdvqy5bccTuXwox_yCRCNCENcV1MrCtcK1kEgnEW0l1pfvsh_pyAlSt_izu-PdLforw_qiY6SRIho9u6IbmHrFGIITQ9uO2YWPV7IPe6cADjd4i6W20r53CLug",
            "priv":"WHOc71CrJoOMcWuQ_uXWrsmRGxSCezRfbC9KnHB9pSgwMQIBAQQgGzbj3MwVBh5BWScKNdN1-HSdUkjhEw_KhMeMnU5YFMOgCgYIKoZIzj0DAQc"
            }""";
    @Autowired
    private CredentialManagementController credentialController;

    @Test
    void contextLoads() {
        assertThat(credentialController).isNotNull();
    }

    @Test
    void dummyTest() throws JOSEException {

        // Self-contained nimbus-jose-jwt sign/verify round-trip - does not exercise any
        // production wiring (DataIntegrityService/JwtUtil, JWTResolveRequestWrapper) or the
        // shared EC `privateKey` constant above, so it is free to use ML-DSA-44.
        try {
            MLDSAKey mldsaJWK = new MLDSAKeyGenerator(JWSAlgorithm.ML_DSA_44).keyID("testkey").generate();
            var otherKey = new MLDSAKeyGenerator(JWSAlgorithm.ML_DSA_44).keyID("1").generate();
            JWKSet jwks = new JWKSet(java.util.List.of(otherKey.toPublicJWK(), mldsaJWK.toPublicJWK()));
            JWSSigner signer = new MLDSASigner(mldsaJWK);
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject("alice")
                    .issuer("http://localhost:8080")
                    .build();
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ML_DSA_44).keyID(mldsaJWK.getKeyID()).build(),
                    claims);
            jwt.sign(signer);
            String jwtString = jwt.serialize();

            SignedJWT receivedJWT = SignedJWT.parse(jwtString);
            JWK jwk = jwks.getKeyByKeyId(receivedJWT.getHeader().getKeyID());
            JWSVerifier verifier = new MLDSAVerifier(jwk.toMLDSAKey());
            assertTrue(receivedJWT.verify(verifier));

        } catch (ParseException e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void testHttpMaxRedirectsSystemPropertyIsSet() {
        var maxRedirects = System.getProperty("http.maxRedirects");
        assertEquals("5", maxRedirects);
    }

}