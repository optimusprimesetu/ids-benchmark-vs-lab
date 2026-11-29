import cic.cs.unb.ca.jnetpcap.*;
import org.jnetpcap.PcapClosedException;

import java.io.PrintWriter;

/** Runs CICFlowMeter on one capture file and writes one CSV of flows. */
public class ExtractFlows {
    public static void main(String[] args) throws Exception {
        long flowTimeout = 120_000_000L;    // same defaults as CICFlowMeter
        long activityTimeout = 5_000_000L;
        try (PrintWriter out = new PrintWriter(args[1])) {
            out.println(FlowFeature.getHeader());
            FlowGenerator generator = new FlowGenerator(true, flowTimeout, activityTimeout);
            generator.addFlowListener(flow -> out.println(flow.dumpFlowBasedFeaturesEx()));
            PacketReader reader = new PacketReader(args[0], true, false);
            while (true) {
                try {
                    BasicPacketInfo packet = reader.nextPacket();
                    if (packet != null) {
                        generator.addPacket(packet);
                    }
                } catch (PcapClosedException end) {
                    break;
                }
            }
            // Flows still open at the end of the capture.
            java.io.File rest = java.io.File.createTempFile("open", ".csv");
            rest.delete();
            generator.dumpLabeledCurrentFlow(rest.getPath(), FlowFeature.getHeader());
            java.nio.file.Files.readAllLines(rest.toPath()).stream().skip(1).forEach(out::println);
        }
    }
}
