# Node + Java 21 + Maven: what `keycloakify build` needs to produce the theme jar.
FROM maven:3.9-eclipse-temurin-21 AS jdk
FROM node:26
COPY --from=jdk /opt/java/openjdk /opt/java/openjdk
COPY --from=jdk /usr/share/maven /usr/share/maven
ENV JAVA_HOME=/opt/java/openjdk PATH=/opt/java/openjdk/bin:/usr/share/maven/bin:$PATH
RUN npm install -g pnpm@10.25.0
