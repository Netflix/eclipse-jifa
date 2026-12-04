package com.netflix.jifa.service;

import java.nio.file.Path;

import org.eclipse.jifa.server.enums.FileType;

public interface PathLookupService
{
    Path lookupFile(Path basePath, FileType type, String name);
}
