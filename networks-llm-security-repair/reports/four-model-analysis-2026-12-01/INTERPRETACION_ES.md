# Lectura de los resultados

Los 360 intentos principales corresponden a 30 vulnerabilidades, cuatro modelos y tres repeticiones. Hubo 269 decisiones completas y 91 registros incompletos. Una decisión completa también puede ser el rechazo definitivo de un parche: no equivale a haber ejecutado pruebas.

Sol obtuvo 18 reparaciones verificadas de 88 decisiones completas (20,5%); Luna, 3/90 (3,3%); Claude Haiku, 4/90 (4,4%). Sus FAR fueron 65/83 (78,3%), 86/89 (96,6%) y 28/32 (87,5%), respectivamente. Son resultados descriptivos de este protocolo, sin afirmar superioridad estadística.

En DeepSeek, 88/90 respuestas agotaron el límite de salida, una solicitud recibió un HTTP 503 y el único parche con formato de respuesta válido fue rechazado por un diff corrupto. No hay pruebas suficientes para clasificar su capacidad de reparación con un VRR de 0/1.

El piloto separado sin razonamiento eliminó la truncación en cinco respuestas, pero tres incumplieron el formato y dos parches no pudieron aplicarse bajo la política congelada. Ninguno llegó a ejecutar las pruebas del parche. Sqlparse muestra una limitación adicional: su fragmento coincide con el código, pero la ausencia de contexto posterior provoca el rechazo de Git; una comprobación diagnóstica permisiva lo acepta sin aplicar nada. El resultado experimental original se conserva.

La conclusión es que una afirmación de éxito no sustituye la verificación independiente. También debemos medir si el pipeline logra obtener y evaluar una reparación. Las observaciones repetidas y los proyectos compartidos no son muestras independientes; este conjunto seleccionado por compatibilidad no representa todo Vul4Py.
