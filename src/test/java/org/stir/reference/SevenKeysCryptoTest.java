package org.stir.reference;

import java.security.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class SevenKeysCryptoTest {
    @Test void exactPayloadDomainCommunityAndProposalAreBoundToSignature() throws Exception {
        var key=KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        String publicKey=Base64.getUrlEncoder().withoutPadding().encodeToString(
            Arrays.copyOfRange(key.getPublic().getEncoded(),key.getPublic().getEncoded().length-32,key.getPublic().getEncoded().length));
        var payload=Map.<String,Object>of("communityId",UUID.randomUUID().toString(),"proposalId",UUID.randomUUID().toString(),
            "beforeDigest","a".repeat(64),"afterDigest","b".repeat(64));
        byte[] message=SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,payload);
        var signer=Signature.getInstance("Ed25519");signer.initSign(key.getPrivate());signer.update(message);
        String signature=Base64.getUrlEncoder().withoutPadding().encodeToString(signer.sign());
        assertDoesNotThrow(()->SevenKeysCrypto.requireSignature(publicKey,signature,message));
        for(String field:List.of("communityId","proposalId","afterDigest")) {
            var changed=new HashMap<>(payload);changed.put(field,"different");
            assertThrows(IllegalArgumentException.class,()->SevenKeysCrypto.requireSignature(publicKey,signature,
                SevenKeysCrypto.message(SevenKeysCrypto.DOMAIN,changed)));
        }
        assertThrows(IllegalArgumentException.class,()->SevenKeysCrypto.requireSignature(publicKey,signature,
            SevenKeysCrypto.message(SevenKeysCrypto.GUARDIAN_DOMAIN,payload)));
        assertThrows(IllegalArgumentException.class,()->SevenKeysCrypto.requireSignature(publicKey,signature+"=",message));
    }
    // Golden vector shared with stir-frontend's governance-signer.test.mjs: same fixed constitution
    // object, same RFC 8785 canonical bytes and SHA-256 hex on both sides of the JCS boundary.
    @Test void initialConstitutionDigestMatchesTheSharedFrontendVector() {
        String canonical=new String(
            org.stir.negotiation.CanonicalJson.canonicalBytes(SevenKeysService.initialConstitution()),java.nio.charset.StandardCharsets.UTF_8);
        assertEquals("{\"concentrationChecksRequired\":true,\"constitutionalThreshold\":7,"+
            "\"creditFloorLowestAllowedMinor\":\"-100000\",\"creditFloorReviewMaxDays\":365,\"guardianMayGovern\":false,"+
            "\"historyImmutable\":true,\"independenceChecksRequired\":true,\"maximumParticipantShareCeiling\":\"0.50\","+
            "\"minimumObservationFloor\":5,\"minimumParticipantFloor\":6,\"provenanceRequired\":true,\"schema\":\"STIR-MARKET-CONSTITUTION-2\"}",
            canonical);
        assertEquals("7de530bbc47c93a853d784170dd57106c173e96461d4501beffb3110880c1cb6",
            org.stir.negotiation.CanonicalJson.sha256Hex(canonical.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }
    /** Schema 1 (bootstrapped before the credit floor bounds) stays valid; schema 2 must carry sane
     * bounds; a constitution can never mix the two. */
    @Test void constitutionSchemasAndCreditFloorBounds() {
        SevenKeysService.validateConstitution(SevenKeysService.schema1Constitution());
        SevenKeysService.validateConstitution(SevenKeysService.initialConstitution());
        for (Object[] bad : new Object[][]{{"creditFloorLowestAllowedMinor","100"},{"creditFloorLowestAllowedMinor","-01"},{"creditFloorLowestAllowedMinor",-100000},
                {"creditFloorReviewMaxDays",29},{"creditFloorReviewMaxDays",1096},{"schema","STIR-MARKET-CONSTITUTION-1"}}) {
            var m=new java.util.LinkedHashMap<>(SevenKeysService.initialConstitution()); m.put((String)bad[0],bad[1]);
            assertThrows(org.springframework.web.server.ResponseStatusException.class,()->SevenKeysService.validateConstitution(m),bad[0]+"="+bad[1]);
        }
        var mixed=new java.util.LinkedHashMap<>(SevenKeysService.schema1Constitution()); mixed.put("creditFloorReviewMaxDays",365);
        assertThrows(org.springframework.web.server.ResponseStatusException.class,()->SevenKeysService.validateConstitution(mixed));
    }
}
