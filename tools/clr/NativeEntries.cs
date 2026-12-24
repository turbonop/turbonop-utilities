// What the runtime itself says of ReadyToRun code: runs some of the
// framework, and prints the entry point of each method whose code the
// runtime took from an image (its R2RGetEntryPoint event), as
//
//   <image> <entry point's RVA> <type> <method> <signature>
//
// with tabs between (compare_entries.py reads it), to compare with what turbonop-clr reads of the same images' tables.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Tracing;
using System.Linq;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

class Entries : EventListener
{
    // (Its compilation diagnostics keyword.)
    const EventKeywords Compilation = (EventKeywords)0x2000000000;
    public static readonly List<object[]> Seen = new();

    protected override void OnEventSourceCreated(EventSource source)
    {
        if (source.Name == "Microsoft-Windows-DotNETRuntime")
        {
            EnableEvents(source, EventLevel.Verbose, Compilation);
        }
    }

    protected override void OnEventWritten(EventWrittenEventArgs e)
    {
        if (e.EventName != null && e.EventName.StartsWith("R2RGetEntryPoint") && e.Payload.Count >= 5)
        {
            lock (Seen) Seen.Add(e.Payload.ToArray());
        }
    }
}

static class Program
{
    record Item(int Id, string Name, double Value, DateTime When);

    static async Task Main()
    {
        using var listener = new Entries();
        var items = Enumerable.Range(0, 100).Select(i => new Item(i, "n" + i, i / 3.0, DateTime.UtcNow.AddDays(i))).ToList();
        string json = JsonSerializer.Serialize(items);
        var back = JsonSerializer.Deserialize<List<Item>>(json);
        var groups = back.GroupBy(i => i.Name.Length).OrderByDescending(g => g.Count()).ToDictionary(g => g.Key, g => g.Sum(i => i.Value));
        var queue = new PriorityQueue<string, int>();
        foreach (var i in items) queue.Enqueue(i.Name, -i.Id);
        var sorted = new SortedDictionary<string, int>();
        while (queue.TryDequeue(out var name, out var id)) sorted[name] = id;
        var matches = Regex.Matches(json, @"n(\d+)").Count;
        await Task.WhenAll(Enumerable.Range(0, 8).Select(async i => { await Task.Delay(i); return i; }));
        try { int.Parse("x"); } catch (FormatException e) { _ = e.ToString(); }
        decimal d = decimal.Parse("12.5") * 3;
        _ = $"{d:N2} {groups.Count} {sorted.Count} {matches} {Guid.NewGuid():N}";
        await Task.Delay(100);
        listener.Dispose();
        var modules = Process.GetCurrentProcess().Modules.Cast<ProcessModule>().ToArray();
        object[][] seen;
        lock (Entries.Seen) seen = Entries.Seen.ToArray();
        foreach (var e in seen)
        {
            ulong at = Convert.ToUInt64(e[4]);
            var m = modules.FirstOrDefault(m => at >= (ulong)m.BaseAddress && at < (ulong)m.BaseAddress + (ulong)m.ModuleMemorySize);
            if (m != null)
            {
                Console.WriteLine(string.Join('\t', m.FileName, (at - (ulong)m.BaseAddress).ToString("x"), e[1], e[2], e[3]));
            }
        }
    }
}
