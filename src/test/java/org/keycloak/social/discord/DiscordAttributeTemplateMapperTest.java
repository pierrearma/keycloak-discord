package org.keycloak.social.discord;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.oidc.mappers.AbstractJsonUserAttributeMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.IdentityProviderSyncMode;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class DiscordAttributeTemplateMapperTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private final DiscordAttributeTemplateMapper mapper = new DiscordAttributeTemplateMapper();

    private BrokeredIdentityContext createContext(ObjectNode profile) {
        IdentityProviderModel idpModel = new IdentityProviderModel();
        idpModel.setAlias("discord");
        idpModel.setEnabled(true);
        BrokeredIdentityContext context = new BrokeredIdentityContext("123456789", idpModel);
        AbstractJsonUserAttributeMapper.storeUserProfileForMapper(context, profile, "discord");
        return context;
    }

    private IdentityProviderMapperModel createMapperModel(String template, String userAttribute) {
        IdentityProviderMapperModel model = new IdentityProviderMapperModel();
        model.setName("test-mapper");
        Map<String, String> config = new HashMap<>();
        if (template != null) {
            config.put(DiscordAttributeTemplateMapper.TEMPLATE, template);
        }
        if (userAttribute != null) {
            config.put(DiscordAttributeTemplateMapper.USER_ATTRIBUTE, userAttribute);
        }
        model.setConfig(config);
        return model;
    }

    @Test
    void testMetadataAndCompatibility() {
        assertEquals("discord-attribute-template-mapper", mapper.getId());
        assertArrayEquals(new String[] { DiscordIdentityProviderFactory.PROVIDER_ID }, mapper.getCompatibleProviders());
        for (IdentityProviderSyncMode mode : IdentityProviderSyncMode.values()) {
            assertTrue(mapper.supportsSyncMode(mode));
        }
    }

    @Test
    void testPreprocessFederatedIdentity_ResolvesClaimIdTemplate() {
        ObjectNode profile = MAPPER.createObjectNode();
        profile.put("id", "428563562701783051");
        profile.put("username", "Pierre");

        BrokeredIdentityContext context = createContext(profile);
        IdentityProviderMapperModel model = createMapperModel("${CLAIM.id}@id.discord", "discord_jid");

        mapper.preprocessFederatedIdentity(mock(KeycloakSession.class), mock(RealmModel.class), model, context);

        assertEquals("428563562701783051@id.discord", context.getUserAttribute("discord_jid"));
    }

    @Test
    void testUpdateBrokeredUser_SetsFormattedAttribute() {
        ObjectNode profile = MAPPER.createObjectNode();
        profile.put("id", "428563562701783051");
        profile.put("username", "Pierre$1\\Test");

        BrokeredIdentityContext context = createContext(profile);
        IdentityProviderMapperModel model = createMapperModel("${ALIAS}:${CLAIM.username | lowercase}", "custom_handle");
        UserModel user = mock(UserModel.class);

        mapper.updateBrokeredUser(mock(KeycloakSession.class), mock(RealmModel.class), user, model, context);

        verify(user).setSingleAttribute("custom_handle", "discord:pierre$1\\test");
    }

    @Test
    void testUnresolvedClaim_SkipsPreprocessAndRemovesOnUpdate() {
        ObjectNode profile = MAPPER.createObjectNode();
        profile.put("id", "428563562701783051");

        BrokeredIdentityContext context = createContext(profile);
        IdentityProviderMapperModel model = createMapperModel("${CLAIM.missing_field}@id.discord", "discord_jid");
        UserModel user = mock(UserModel.class);

        mapper.preprocessFederatedIdentity(mock(KeycloakSession.class), mock(RealmModel.class), model, context);
        assertNull(context.getUserAttribute("discord_jid"));

        mapper.updateBrokeredUser(mock(KeycloakSession.class), mock(RealmModel.class), user, model, context);
        verify(user).removeAttribute("discord_jid");
    }
}
