<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/select-authenticator.ftl (Apache-2.0).
     Changed: each choice is a real button, so that it also works with a keyboard. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("loginChooseAuthenticator")}
    <#elseif section = "form">
        <ul class="choices">
            <#list auth.authenticationSelections as choice>
                <li><form id="kc-select-credential-form<#if choice?index != 0>-${choice?index}</#if>" action="${url.loginAction}" method="post">
                    <input type="hidden" name="authenticationExecution" value="${choice.authExecId}">
                    <button role="button" type="submit"><strong>${msg('${choice.displayName}')}</strong><span>${msg('${choice.helpText}')}</span></button>
                </form></li>
            </#list>
        </ul>
    </#if>
</@layout.registrationLayout>
