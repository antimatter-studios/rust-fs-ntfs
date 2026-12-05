# PowerShell 5.1 has no Span or Stream.ReadExactly. Fill each buffer even
# when the source (in particular a ZIP entry) returns short reads.
function Initialize-SlateBlockReader {
    if ('SlateBlockReader' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.IO;

public static class SlateBlockReader
{
    public static int Read(Stream source, byte[] buffer, int length)
    {
        int count = 0;
        while (count < length)
        {
            int read = source.Read(buffer, count, length - count);
            if (read == 0) break;
            count += read;
        }
        return count;
    }

    public static bool HasData(byte[] buffer, int count)
    {
        for (int i = 0; i < count; i++)
            if (buffer[i] != 0) return true;
        return false;
    }
}
'@
}
