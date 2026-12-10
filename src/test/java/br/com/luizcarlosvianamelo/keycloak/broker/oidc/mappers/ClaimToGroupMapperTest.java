package br.com.luizcarlosvianamelo.keycloak.broker.oidc.mappers;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.util.Map;
import java.util.stream.Stream;

import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class ClaimToGroupMapperTest {

    @Mock
    private KeycloakSession session;

    @Mock
    private RealmModel realm;

    @Mock
    private UserModel user;

    @Mock
    private GroupModel adminGroup;

    @Mock
    private GroupModel modGroup;

    @Mock
    private GroupModel oldGroup;

    @Test
    void testUpdateBrokeredUser_SyncsGroupsInSingleRealmScan() throws Exception {
        ObjectMapper objectMapper = new ObjectMapper();
        JsonNode profile = objectMapper.readTree("""
                {
                  "id": "123",
                  "discord-groups": ["Admin", "Mod"]
                }
                """);

        IdentityProviderModel idpModel = new IdentityProviderModel();
        idpModel.setEnabled(true);
        BrokeredIdentityContext context = new BrokeredIdentityContext("123", idpModel);
        context.getContextData().put(OIDCIdentityProvider.USER_INFO, profile);

        IdentityProviderMapperModel mapperModel = new IdentityProviderMapperModel();
        mapperModel.setIdentityProviderAlias("discord");
        mapperModel.setConfig(Map.of("claim", "discord-groups", "create_groups", "false"));

        when(adminGroup.getName()).thenReturn("Admin");
        when(modGroup.getName()).thenReturn("Mod");
        when(oldGroup.getName()).thenReturn("OldRole");

        when(realm.getName()).thenReturn("test-realm");
        when(user.getUsername()).thenReturn("nelly");
        when(user.getGroupsStream()).thenReturn(Stream.of(adminGroup, oldGroup));
        when(realm.getGroupsStream()).thenReturn(Stream.of(adminGroup, modGroup, oldGroup));

        ClaimToGroupMapper mapper = new ClaimToGroupMapper();
        mapper.updateBrokeredUser(session, realm, user, mapperModel, context);

        verify(user).leaveGroup(oldGroup);
        verify(user).joinGroup(modGroup);
        verify(user, never()).joinGroup(adminGroup);
        verify(user, never()).leaveGroup(adminGroup);
        verify(realm, times(1)).getGroupsStream();
    }
}
