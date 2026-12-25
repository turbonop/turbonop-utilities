' Visual Basic's: a default namespace, and imports of the project's and XML's.
Imports System.Collections.Generic
Imports <xmlns:book="urn:books">

Public Module Legacy
    Public Function Count(items As List(Of Integer)) As Integer
        Const Extra As Integer = 5
        Return items.Count + Extra
    End Function
End Module
