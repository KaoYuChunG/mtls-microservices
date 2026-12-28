FROM eclipse-temurin:21-jdk AS build

WORKDIR /workspace
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN chmod +x mvnw && ./mvnw -B dependency:go-offline
COPY src src
RUN ./mvnw -B package -Dmaven.test.skip=true

FROM eclipse-temurin:21-jre
WORKDIR /app
COPY --from=build /workspace/target/orderservice-0.0.1-SNAPSHOT.jar app.jar
USER 10001:10001
EXPOSE 8444
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
