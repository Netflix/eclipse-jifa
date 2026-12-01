package com.netflix.jifa.security;

import com.netflix.springboot.sso.caller.CallerIdentity;
import com.netflix.springboot.sso.caller.SsoCaller;
import com.netflix.springboot.sso.caller.UserAttributes;
import org.eclipse.jifa.server.domain.entity.shared.user.UserEntity;
import org.eclipse.jifa.server.repository.ExternalLoginDataRepo;
import org.eclipse.jifa.server.repository.LoginDataRepo;
import org.eclipse.jifa.server.repository.UserRepo;
import org.eclipse.jifa.server.service.CipherService;
import org.eclipse.jifa.server.service.JwtService;
import org.eclipse.jifa.server.service.impl.UserServiceImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.Optional;

/**
 * Maps the authenticated caller to a JIFA user.
 *
 * <p>SBN authenticates every caller, so JIFA's own login and user database are not used. For an authenticated
 * caller, the current user carries the caller's name. It is a local JIFA admin if the initial user is in
 * {@code fc.adminGroup}. The admin flag only enables JIFA's admin features in the UI. It does not decide heap dump
 * access, which {@link HeapDumpAccess} does.</p>
 *
 * <p>Without an authenticated caller, the upstream behavior applies.</p>
 */
public class NetflixUserService extends UserServiceImpl {

    private final String adminGroup;

    public NetflixUserService(TransactionTemplate transactionTemplate,
                              UserRepo userRepo,
                              LoginDataRepo loginDataRepo,
                              ExternalLoginDataRepo externalLoginDataRepo,
                              CipherService cipherService,
                              PasswordEncoder encoder,
                              JwtService jwtService,
                              String adminGroup) {
        super(transactionTemplate, userRepo, loginDataRepo, externalLoginDataRepo, cipherService, encoder, jwtService);
        this.adminGroup = adminGroup;
    }

    @Override
    public UserEntity getCurrentUser() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()) {
            return userOf(authentication, adminGroup);
        }
        return super.getCurrentUser();
    }

    @Override
    public UserEntity getCurrentUserRef() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()) {
            return userOf(authentication, adminGroup);
        }
        return super.getCurrentUserRef();
    }

    static UserEntity userOf(Authentication authentication, String adminGroup) {
        UserEntity user = new UserEntity();
        user.setName(authentication.getName());
        user.setAdmin(isInitialUserInGroup(authentication, adminGroup));
        return user;
    }

    private static boolean isInitialUserInGroup(Authentication authentication, String group) {
        if (!(authentication instanceof SsoCaller caller) || group == null || group.isBlank()) {
            return false;
        }
        CallerIdentity initial = caller.getInitial();
        // An application identity has no user and is never an admin.
        Optional<UserAttributes> user = initial == null ? Optional.empty() : initial.getUser();
        return user.map(UserAttributes::getGroups).map(groups -> groups.contains(group)).orElse(false);
    }
}
