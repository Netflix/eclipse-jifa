/********************************************************************************
 * Copyright (c) 2026 Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 ********************************************************************************/
package com.netflix.jifa.service;

import com.netflix.jifa.security.NetflixUserService;
import org.eclipse.jifa.autoconfigure.JifaServiceAutoConfiguration;
import org.eclipse.jifa.server.repository.ExternalLoginDataRepo;
import org.eclipse.jifa.server.repository.LoginDataRepo;
import org.eclipse.jifa.server.repository.UserRepo;
import org.eclipse.jifa.server.service.CipherService;
import org.eclipse.jifa.server.service.JwtService;
import org.eclipse.jifa.server.service.impl.netflix.PathLookupService;
import org.eclipse.jifa.server.service.impl.netflix.PathLookupServiceImpl;
import org.eclipse.jifa.server.service.impl.netflix.ReadAheadService;
import org.eclipse.jifa.server.service.impl.netflix.ReadOnlyFileServiceImpl;
import org.eclipse.jifa.server.service.impl.netflix.ReadOnlyStorageServiceImpl;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

@AutoConfiguration(before = JifaServiceAutoConfiguration.class)
public class NetflixJifaServiceAutoConfiguration {

    @Bean
    public PathLookupServiceImpl pathLookupService() {
        return new PathLookupServiceImpl();
    }

    @Bean
    public ReadAheadService readAheadService() {
        return new ReadAheadService();
    }

    @Bean
    public ReadOnlyStorageServiceImpl readOnlyStorageService(PathLookupService pathLookupService) {
        return new ReadOnlyStorageServiceImpl(pathLookupService);
    }

    @Bean
    public ReadOnlyFileServiceImpl readOnlyFileService(PathLookupService pathLookupService,
                                                       ReadAheadService readAheadService) {
        return new ReadOnlyFileServiceImpl(pathLookupService, readAheadService);
    }

    @Bean
    public NetflixUserService netflixUserService(TransactionTemplate transactionTemplate,
                                                 UserRepo userRepo,
                                                 LoginDataRepo loginDataRepo,
                                                 ExternalLoginDataRepo externalLoginDataRepo,
                                                 CipherService cipherService,
                                                 PasswordEncoder encoder,
                                                 JwtService jwtService,
                                                 @Value("${fc.adminGroup}") String adminGroup) {
        return new NetflixUserService(transactionTemplate,
                                      userRepo,
                                      loginDataRepo,
                                      externalLoginDataRepo,
                                      cipherService,
                                      encoder,
                                      jwtService,
                                      adminGroup);
    }
}
