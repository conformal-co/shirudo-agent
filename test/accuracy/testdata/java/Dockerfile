FROM maven:3.9-eclipse-temurin-17 AS b
WORKDIR /src
COPY pom.xml .
RUN mvn -q -B dependency:go-offline
COPY src src
RUN mvn -q -B package -DskipTests && cp target/invjava-0.0.1.jar /app.jar && mvn -q -B dependency:list -DoutputFile=/deps.txt -DincludeScope=runtime
FROM eclipse-temurin:17-jre
COPY --from=b /app.jar /deps.txt /app/
CMD ["java", "-jar", "/app/app.jar"]
