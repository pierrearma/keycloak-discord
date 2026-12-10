package org.keycloak.social.discord;

import org.jboss.logging.Logger;
import org.keycloak.broker.oidc.mappers.AbstractClaimMapper;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.IdentityProviderSyncMode;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Identity Provider Mapper that formats a user attribute value from a template
 * using Discord profile claims (e.g. "${CLAIM.id}@id.discord").
 */
public class DiscordAttributeTemplateMapper extends AbstractClaimMapper {

    private static final Logger logger = Logger.getLogger(DiscordAttributeTemplateMapper.class);

    public static final String PROVIDER_ID = "discord-attribute-template-mapper";
    public static final String TEMPLATE = "template";
    public static final String USER_ATTRIBUTE = "userAttribute";

    private static final String[] COMPATIBLE_PROVIDERS = new String[] {
            DiscordIdentityProviderFactory.PROVIDER_ID
    };

    private static final Set<IdentityProviderSyncMode> IDENTITY_PROVIDER_SYNC_MODES =
            new HashSet<>(Arrays.asList(IdentityProviderSyncMode.values()));

    private static final Pattern SUBSTITUTION = Pattern.compile("\\$\\{([^}]+?)(?:\\s*\\|\\s*(\\S+)\\s*)?\\}");

    private static final Map<String, UnaryOperator<String>> TRANSFORMERS = Map.of(
            "lowercase", s -> s.toLowerCase(Locale.ROOT),
            "uppercase", s -> s.toUpperCase(Locale.ROOT)
    );

    private static final List<ProviderConfigProperty> CONFIG_PROPERTIES = new ArrayList<>();

    static {
        ProviderConfigProperty templateProp = new ProviderConfigProperty();
        templateProp.setName(TEMPLATE);
        templateProp.setLabel("Template");
        templateProp.setHelpText(
                "Template to format the user attribute value. Substitutions are enclosed in ${}. "
                        + "For example: '${CLAIM.id}@id.discord'. "
                        + "ALIAS is the provider alias, UUID generates a random UUID, and CLAIM.<NAME> references a Discord profile JSON field "
                        + "(e.g. id, username, global_name, email, picture). "
                        + "Append |lowercase or |uppercase to transform a value (e.g. '${CLAIM.username | lowercase}')."
        );
        templateProp.setType(ProviderConfigProperty.STRING_TYPE);
        templateProp.setDefaultValue("${CLAIM.id}@id.discord");
        CONFIG_PROPERTIES.add(templateProp);

        ProviderConfigProperty attrProp = new ProviderConfigProperty();
        attrProp.setName(USER_ATTRIBUTE);
        attrProp.setLabel("User Attribute Name");
        attrProp.setHelpText("User attribute name to store the formatted value into.");
        attrProp.setType(ProviderConfigProperty.USER_PROFILE_ATTRIBUTE_LIST_TYPE);
        CONFIG_PROPERTIES.add(attrProp);
    }

    @Override
    public boolean supportsSyncMode(IdentityProviderSyncMode syncMode) {
        return IDENTITY_PROVIDER_SYNC_MODES.contains(syncMode);
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return CONFIG_PROPERTIES;
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String[] getCompatibleProviders() {
        return COMPATIBLE_PROVIDERS;
    }

    @Override
    public String getDisplayCategory() {
        return "Attribute Importer";
    }

    @Override
    public String getDisplayType() {
        return "Attribute Template Importer";
    }

    @Override
    public String getHelpText() {
        return "Format a user attribute value using a template with Discord profile claims (e.g. '${CLAIM.id}@id.discord').";
    }

    @Override
    public void preprocessFederatedIdentity(KeycloakSession session, RealmModel realm,
            IdentityProviderMapperModel mapperModel, BrokeredIdentityContext context) {
        String attribute = getAttributeName(mapperModel);
        if (attribute == null) {
            return;
        }
        String value = resolveTemplate(mapperModel, context);
        if (value != null) {
            context.setUserAttribute(attribute, value);
        }
    }

    @Override
    public void updateBrokeredUserLegacy(KeycloakSession session, RealmModel realm, UserModel user,
            IdentityProviderMapperModel mapperModel, BrokeredIdentityContext context) {
        // Legacy sync mode does not update attributes
    }

    @Override
    public void updateBrokeredUser(KeycloakSession session, RealmModel realm, UserModel user,
            IdentityProviderMapperModel mapperModel, BrokeredIdentityContext context) {
        String attribute = getAttributeName(mapperModel);
        if (attribute == null) {
            return;
        }
        String value = resolveTemplate(mapperModel, context);
        if (value == null) {
            user.removeAttribute(attribute);
        } else {
            user.setSingleAttribute(attribute, value);
        }
    }

    private String getAttributeName(IdentityProviderMapperModel mapperModel) {
        String attribute = mapperModel.getConfig().get(USER_ATTRIBUTE);
        if (attribute == null || attribute.trim().isEmpty()) {
            logger.warnf("User attribute name is not configured for mapper %s", mapperModel.getName());
            return null;
        }
        return attribute.trim();
    }

    String resolveTemplate(IdentityProviderMapperModel mapperModel, BrokeredIdentityContext context) {
        String template = mapperModel.getConfig().get(TEMPLATE);
        if (template == null || template.isEmpty()) {
            return null;
        }

        Matcher matcher = SUBSTITUTION.matcher(template);
        StringBuffer sb = new StringBuffer();
        boolean hasUnresolvedVariable = false;

        while (matcher.find()) {
            String variable = matcher.group(1).trim();
            String transformerName = matcher.group(2);
            UnaryOperator<String> transformer = Optional.ofNullable(transformerName)
                    .map(TRANSFORMERS::get)
                    .orElse(UnaryOperator.identity());

            String replacement;
            if ("ALIAS".equals(variable)) {
                replacement = transformer.apply(context.getIdpConfig().getAlias());
            } else if ("UUID".equals(variable)) {
                replacement = transformer.apply(KeycloakModelUtils.generateId());
            } else if (variable.startsWith("CLAIM.")) {
                String claimName = variable.substring("CLAIM.".length());
                Object value = AbstractClaimMapper.getClaimValue(context, claimName);
                if (value == null) {
                    hasUnresolvedVariable = true;
                    replacement = "";
                } else {
                    if (value instanceof Collection<?> col && col.size() == 1) {
                        value = col.iterator().next();
                    }
                    replacement = transformer.apply(value.toString());
                }
            } else {
                replacement = variable;
            }

            matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
        }
        matcher.appendTail(sb);

        if (hasUnresolvedVariable) {
            logger.warnf("Attribute template '%s' for identity provider '%s' contains unresolved claims.",
                    template, context.getIdpConfig().getAlias());
            return null;
        }

        return sb.toString();
    }
}
