FROM eclipse-temurin:21-jre
WORKDIR /app
COPY secguard-governance.jar app.jar
EXPOSE 8080
ENTRYPOINT ["java", "-jar", "app.jar"]