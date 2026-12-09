# syntax=docker/dockerfile:1
# ---- Stage 1: build the jar ----
FROM maven:3.10.0-eclipse-temurin-27 AS build
WORKDIR /build
# Copy the pom first so the dependency layer is cached until pom.xml changes.
COPY pom.xml .
RUN mvn -B -q dependency:go-offline
COPY src ./src
RUN mvn -B -q -DskipTests package

# ---- Stage 2: minimal runtime, non-root ----
FROM eclipse-temurin:21-jre
RUN groupadd --system app && useradd --system --gid app --no-create-home app
WORKDIR /app
COPY --from=build /build/target/privacyvault-*.jar app.jar
USER app
EXPOSE 8080
# Container-aware heap sizing; Render injects PORT (see application.yml).
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]
