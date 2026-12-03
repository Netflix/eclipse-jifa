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
import org.eclipse.jifa.server.Configuration;
import org.eclipse.jifa.server.enums.Role;
import org.eclipse.jifa.server.repository.ExternalLoginDataRepo;
import org.eclipse.jifa.server.repository.LoginDataRepo;
import org.eclipse.jifa.server.repository.UserRepo;
import org.eclipse.jifa.server.service.CipherService;
import org.eclipse.jifa.server.service.FileService;
import org.eclipse.jifa.server.service.JwtService;
import org.eclipse.jifa.server.service.StorageService;
import org.eclipse.jifa.server.service.UserService;
import org.eclipse.jifa.server.service.impl.FileServiceImpl;
import org.eclipse.jifa.server.service.impl.StorageServiceImpl;
import org.eclipse.jifa.server.service.impl.netflix.PathLookupService;
import org.eclipse.jifa.server.service.impl.netflix.PathLookupServiceImpl;
import org.eclipse.jifa.server.service.impl.netflix.ReadAheadService;
import org.eclipse.jifa.server.service.impl.netflix.ReadOnlyFileServiceImpl;
import org.eclipse.jifa.server.service.impl.netflix.ReadOnlyStorageServiceImpl;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.support.TransactionTemplate;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

public class TestNetflixJifaServiceAutoConfiguration {

    @TempDir
    private Path storagePath;

    @Test
    public void replacesTheDefaultStorageService() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(StorageService.class);
            assertThat(context).hasSingleBean(ReadOnlyStorageServiceImpl.class);
            assertThat(context).doesNotHaveBean(StorageServiceImpl.class);
            assertThat(context.getBeanFactory().getBeanDefinition("readOnlyStorageService").isPrimary()).isFalse();
        });
    }

    @Test
    public void replacesTheDefaultFileService() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(FileService.class);
            assertThat(context).hasSingleBean(ReadOnlyFileServiceImpl.class);
            assertThat(context).doesNotHaveBean(FileServiceImpl.class);
            assertThat(context.getBeanFactory().getBeanDefinition("readOnlyFileService").isPrimary()).isFalse();
        });
    }

    @Test
    public void replacesTheDefaultUserService() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(UserService.class);
            assertThat(context).hasSingleBean(NetflixUserService.class);
            assertThat(context).doesNotHaveBean("userService");
            assertThat(context.getBeanFactory().getBeanDefinition("netflixUserService").isPrimary()).isFalse();
        });
    }

    @Test
    public void registersTheNetflixStorageHelpers() {
        runner().run(context -> {
            assertThat(context).hasSingleBean(PathLookupService.class);
            assertThat(context).hasSingleBean(PathLookupServiceImpl.class);
            assertThat(context).hasSingleBean(ReadAheadService.class);
        });
    }

    private ApplicationContextRunner runner() {
        return new ApplicationContextRunner()
                .withConfiguration(AutoConfigurations.of(NetflixJifaServiceAutoConfiguration.class,
                                                         JifaServiceAutoConfiguration.class))
                .withBean(Configuration.class, this::configuration)
                .withBean(TransactionTemplate.class, () -> mock(TransactionTemplate.class))
                .withBean(UserRepo.class, () -> mock(UserRepo.class))
                .withBean(LoginDataRepo.class, () -> mock(LoginDataRepo.class))
                .withBean(ExternalLoginDataRepo.class, () -> mock(ExternalLoginDataRepo.class))
                .withBean(CipherService.class, () -> mock(CipherService.class))
                .withBean(PasswordEncoder.class, () -> mock(PasswordEncoder.class))
                .withBean(JwtService.class, () -> mock(JwtService.class))
                .withPropertyValues("fc.adminGroup=jifa-admins", "fc.ssmOutputPath=" + storagePath);
    }

    private Configuration configuration() {
        Configuration configuration = new Configuration();
        configuration.setRole(Role.STANDALONE_WORKER);
        configuration.setStoragePath(storagePath);
        configuration.setAdminUsername(null);
        return configuration;
    }
}
