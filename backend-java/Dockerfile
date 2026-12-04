FROM maven:3.9-eclipse-temurin-21 AS build
WORKDIR /workspace
COPY pom.xml .
COPY secguard-shared-kernel/pom.xml secguard-shared-kernel/
COPY secguard-asset-context/pom.xml secguard-asset-context/
COPY secguard-orchestration-context/pom.xml secguard-orchestration-context/
COPY secguard-governance-context/pom.xml secguard-governance-context/
COPY secguard-bootstrap/pom.xml secguard-bootstrap/
COPY secguard-shared-kernel/src secguard-shared-kernel/src
COPY secguard-asset-context/src secguard-asset-context/src
COPY secguard-orchestration-context/src secguard-orchestration-context/src
COPY secguard-governance-context/src secguard-governance-context/src
COPY secguard-bootstrap/src secguard-bootstrap/src
RUN mvn -B -DskipTests clean package

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /workspace/secguard-bootstrap/target/*.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]
