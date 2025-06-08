-- Enable fast alert logging
alert_fast = {
    file = true,
    limit = 1000,
    directory = "./logs",
    filename = 'alert.fast',
    meta = true,
    packet = true
}

outputs = {
    alert_fast
}