//-----------------------------------------------------------------------------
// Filename: DtlsSrtpTransportReceiveUnitTest.cs
//
// Description: DtlsSrtpTransport.Receive waits on a semaphore. A wait of 0 is
// infinite (BouncyCastle DatagramReceiver contract), so Close must wake a
// waiting Receive, or its thread would wait forever once no datagram comes.
//
// License:
// BSD 3-Clause "New" or "Revised" License, see included LICENSE.md file.
//-----------------------------------------------------------------------------

using System.Threading.Tasks;
using SIPSorcery.Net.SharpSRTP.DTLSSRTP;
using Xunit;

namespace SIPSorcery.Net.UnitTests
{
    [Trait("Category", "unit")]
    public class DtlsSrtpTransportReceiveUnitTest
    {
        private static DtlsSrtpTransport CreateTransport() => new DtlsSrtpTransport(new DtlsSrtpClient());

        [Fact]
        public async Task CloseWakesReceiveWaitingWithoutTimeout()
        {
            var transport = CreateTransport();
            var receive = Task.Run(() => transport.Receive(new byte[1500], 0, 1500, 0));

            await Task.Delay(200);
            Assert.False(receive.IsCompleted);

            transport.Close();

            Assert.Same(receive, await Task.WhenAny(receive, Task.Delay(5000)));
            Assert.Equal(-1, await receive);
        }

        [Fact]
        public async Task DatagramWakesReceiveWaitingWithoutTimeout()
        {
            var transport = CreateTransport();
            var buffer = new byte[1500];
            var receive = Task.Run(() => transport.Receive(buffer, 0, buffer.Length, 0));

            await Task.Delay(200);
            transport.WriteToRecvStream(new byte[] { 1, 2, 3 });

            Assert.Same(receive, await Task.WhenAny(receive, Task.Delay(5000)));
            Assert.Equal(3, await receive);
            Assert.Equal(new byte[] { 1, 2, 3 }, buffer[..3]);
        }

        [Fact]
        public void ReceiveAfterCloseReturnsAtOnce()
        {
            var transport = CreateTransport();
            transport.Close();

            Assert.Equal(-1, transport.Receive(new byte[1500], 0, 1500, 0));
            Assert.Equal(-1, transport.Receive(new byte[1500], 0, 1500, 60000));
        }

        [Fact]
        public void ReceiveTimesOut()
        {
            var transport = CreateTransport();
            var watch = System.Diagnostics.Stopwatch.StartNew();

            Assert.Equal(-1, transport.Receive(new byte[1500], 0, 1500, 100));
            Assert.InRange(watch.ElapsedMilliseconds, 90, 2000);
        }
    }
}
