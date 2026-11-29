FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    default-jdk-headless libpcap0.8 libcommons-lang3-java libcommons-math3-java \
    libslf4j-java && rm -rf /var/lib/apt/lists/*
# Build context: a copy of github.com/ahlashkari/CICFlowMeter plus ExtractFlows.java
COPY cicflowmeter /src
COPY ExtractFlows.java /src/ExtractFlows.java
WORKDIR /src
ENV JARS=/src/jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar:/usr/share/java/commons-lang3.jar:/usr/share/java/commons-math3.jar:/usr/share/java/slf4j-api.jar:/usr/share/java/slf4j-nop.jar
# Utils only uses Apache Tika to recognise pcap files, which we do not need.
RUN sed -i '/import org.apache.tika/d; s/return isPcapFile(new Tika().detect([a-z]*));/return true;/; s/catch (IOException e) {/catch (Exception e) {/' \
    src/main/java/cic/cs/unb/ca/jnetpcap/Utils.java \
 && ln -s libpcap.so.0.8 "$(dirname "$(find /usr/lib -name libpcap.so.0.8)")/libpcap.so" \
 && mkdir /out && javac -nowarn -d /out -cp "$JARS" -sourcepath src/main/java ExtractFlows.java
ENTRYPOINT ["sh", "-c", "exec java -cp /out:$JARS -Djava.library.path=/src/jnetpcap/linux/jnetpcap-1.4.r1425 ExtractFlows \"$@\"", "--"]
