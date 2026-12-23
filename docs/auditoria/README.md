# Auditoria das etapas ignoradas

Em 15/12/2026, a análise de 1.420 registros encontrou 634 execuções sem etapas ignoradas, 9 sem histórico de etapas e 777 com pelo menos uma etapa ignorada.

Nas 777, todas as omissões tinham justificativa de dependência registrada pelo orquestrador. Essa justificativa informa que uma condição anterior não foi atendida. Ela não explica a causa nem demonstra se a decisão foi correta. Nenhuma dessas 777 registrava aborto ou erro geral ou de etapa.

Das 777, 776 registraram conclusão do relatório. Entre essas 776, três não tinham caminho de exportação GRC registrado. Em uma das 777 não foi possível confirmar conclusão do relatório. A presença de um caminho não comprova entrega. Para verificar entrega, é necessário confrontar com recibos de importação.

## Reprodução

Nesta pasta, execute os testes e a consulta sobre uma cópia privada do banco com seu WAL correspondente.

    python3 -B -m unittest -v
    python3 -B resumo.py /caminho/da/copia/reconforge.db

O resumo conta cada execução uma vez por categoria. As contagens de relatório são subconjuntos das execuções com omissão. O programa consulta o SQLite em modo de leitura, exige aprovação do quick_check e imprime apenas totais. A cópia temporária usada nesta análise veio do disco da VM ligada e não foi um snapshot atômico. O teste de integridade estrutural passou. Nenhum teste de rede foi realizado.

## Conciliação dos relatórios arquivados

Execute `python3 contagem.py PASTA_DOS_RELATORIOS` para obter um CSV com os totais recalculados por arquivo JSON do ReconForge com run_id. O ID identifica o relatório base e pode representar uma consolidação. A contagem inclui todas as entradas do arquivo, sem deduplicação. O CSV não comprova quantos achados foram persistidos.
