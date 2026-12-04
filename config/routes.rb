Rails.application.routes.draw do
  get 'virus_total/query', to: 'virus_total#query'
  root 'virus_total#query' # optional - if you want this as homepage
end