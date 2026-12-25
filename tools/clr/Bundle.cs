// Puts .NET applications in one file each, as `dotnet publish
// /p:PublishSingleFile=true` does, with the .NET SDK's own bundler
// (Microsoft.NET.HostModel), around a host of ours: see bundle.py.
//
//     Bundle <directory of the host and the files> <host> <output directory> <version of .NET> <system> [compressed]
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.NET.HostModel.Bundle;

static class Bundle
{
    static int Main(string[] args)
    {
        var compressed = args.Length > 5;
        var options = BundleOptions.BundleAllContent | BundleOptions.BundleSymbolFiles;
        if (compressed)
            options |= BundleOptions.EnableCompression;
        var bundler = new Bundler(args[1], args[2], options, OSPlatform.Create(args[4]), Architecture.X64, new Version(args[3]));
        var files = new List<FileSpec>();
        foreach (var path in Directory.GetFiles(args[0], "*", SearchOption.AllDirectories))
            files.Add(new FileSpec(path, Path.GetRelativePath(args[0], path).Replace('\\', '/')));
        files.Sort((a, b) => string.CompareOrdinal(a.BundleRelativePath, b.BundleRelativePath));
        bundler.GenerateBundle(files);
        // What it says it put where, for the tests to compare with.
        foreach (var file in bundler.BundleManifest.Files)
            Console.WriteLine($"{file.Type} {file.Offset:x} {file.Size} {file.CompressedSize} {file.RelativePath}");
        return 0;
    }
}
