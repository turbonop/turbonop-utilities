// Runs the program given (an assembly with an entry point) with its arguments,
// and writes to the file given which of the methods of the assemblies beside it
// the runtime compiled, or took the native code of from an image, as
//
//   <assembly> <method's token>
//
// with a tab between: what turbonop-references' trimming must know to be used.
//
//   dotnet Ran.dll <output> <program> [arguments]
using System;
using System.Collections.Generic;
using System.Diagnostics.Tracing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.Loader;
using System.Threading;
using System.Threading.Tasks;

sealed class Methods : EventListener
{
    // (JIT, NGEN, and Loader keywords, and the compilation diagnostics one.)
    const EventKeywords Kinds = (EventKeywords)(0x10 | 0x20 | 0x8 | 0x2000000000);
    public readonly List<object[]> Loaded = new();
    public readonly List<object[]> Taken = new();

    protected override void OnEventSourceCreated(EventSource source)
    {
        if (source.Name == "Microsoft-Windows-DotNETRuntime")
        {
            EnableEvents(source, EventLevel.Verbose, Kinds);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs e)
    {
        if (e.EventName == null) return;
        if (e.EventName.StartsWith("MethodLoadVerbose"))
        {
            // MethodID, ModuleID, start, size, token, flags, namespace, name, signature
            lock (this) Loaded.Add(e.Payload.ToArray());
        }
        else if (e.EventName.StartsWith("R2RGetEntryPoint_") || e.EventName == "R2RGetEntryPoint")
        {
            // MethodID, namespace, name, signature, entry point
            lock (this) Taken.Add(e.Payload.ToArray());
        }
    }
}

static class Runner
{
    // The name of a type, without its arguments.
    static string Bare(string type)
    {
        int end = type.IndexOf('[');
        return end < 0 ? type : type[..end];
    }

    static async Task<int> Main(string[] args)
    {
        string program = Path.GetFullPath(args[1]);
        string beside = Path.GetDirectoryName(program);
        AssemblyLoadContext.Default.Resolving += (context, name) =>
        {
            string path = Path.Combine(beside, name.Name + ".dll");
            return File.Exists(path) ? context.LoadFromAssemblyPath(path) : null;
        };
        var listener = new Methods();
        var assembly = AssemblyLoadContext.Default.LoadFromAssemblyPath(program);
        var output = Console.Out;
        Console.SetOut(TextWriter.Null);
        object result = assembly.EntryPoint.Invoke(null,
            assembly.EntryPoint.GetParameters().Length == 0 ? null : new object[] { args.Skip(2).ToArray() });
        if (result is Task task) await task;
        await Task.Delay(500);
        Console.SetOut(output);
        object[][] loaded, taken;
        lock (listener)
        {
            loaded = listener.Loaded.ToArray();
            taken = listener.Taken.ToArray();
        }
        // (Of overloads whose code was in an image, which one isn't known: they
        // are left out.)
        var lines = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var a in AssemblyLoadContext.Default.Assemblies)
        {
            if (a.IsDynamic || Path.GetDirectoryName(a.Location) != beside) continue;
            var all = new Dictionary<(string, string), List<MethodBase>>();
            foreach (var type in a.GetTypes())
            {
                const BindingFlags Every = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static
                    | BindingFlags.Instance | BindingFlags.DeclaredOnly;
                foreach (var m in type.GetMethods(Every).Cast<MethodBase>().Concat(type.GetConstructors(Every)))
                {
                    var key = (type.FullName, m.Name);
                    if (!all.TryGetValue(key, out var same)) all[key] = same = new();
                    same.Add(m);
                }
            }
            string own = Path.GetFileName(a.Location);
            foreach (var e in loaded)
            {
                // (It has the token, in which assembly it doesn't say.)
                int token = (int)(uint)e[4];
                if (all.TryGetValue((Bare((string)e[6]), (string)e[7]), out var same)
                    && same.Any(m => m.MetadataToken == token))
                {
                    lines.Add($"{own}\t{token:x8}");
                }
            }
            foreach (var e in taken)
            {
                if (all.TryGetValue((Bare((string)e[1]), (string)e[2]), out var same) && same.Count == 1)
                {
                    lines.Add($"{own}\t{same[0].MetadataToken:x8}");
                }
            }
        }
        File.WriteAllText(args[0], string.Join('\n', lines) + "\n");
        Console.Error.WriteLine($"{lines.Count} methods ran");
        return 0;
    }
}
