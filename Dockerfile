FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY Directory.Build.props Misp2Sentinel.slnx ./
COPY src/Misp2Sentinel.Core/Misp2Sentinel.Core.csproj src/Misp2Sentinel.Core/
COPY src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj src/Misp2Sentinel.Cli/

RUN dotnet restore src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj

COPY src/Misp2Sentinel.Core/ src/Misp2Sentinel.Core/
COPY src/Misp2Sentinel.Cli/ src/Misp2Sentinel.Cli/

RUN dotnet publish src/Misp2Sentinel.Cli/Misp2Sentinel.Cli.csproj \
    -c Release \
    -o /app/publish \
    --no-restore

FROM mcr.microsoft.com/dotnet/runtime:10.0 AS runtime
WORKDIR /app

COPY --from=build /app/publish ./

ENTRYPOINT ["dotnet", "misp2sentinel.dll"]
